## 当前源码进展

课程归档批处理可显式设置 `AEGISAV_RULE_PROFILE=archive2025_candidates`，并关闭
`AEGISAV_ENABLE_GENERIC_YARA`。此档对非 PE 同样运行 YARA，另加载 287 条静态 Sigma。
启动后先核对 status.json 中的 scan_profile.rule_profile 和 engines，确认包含 sigma_static。
新策略 v4 不复用旧版断点，旧的 YARA 编译包也需重新生成。带归档摘要启动时，工作目录与 `/opt/aegisav-course-run` 下的 scan.py 必须一致，否则拒绝启动。正式扫描前按[队友测试步骤](course-runtime/README.md)运行自检。正在运行的任务请保留原部署和输出目录。详见[批量统计口径](docs/EVALUATION.md)。

队友的[离线课程扫描入口](course-runtime/scan.py)和[首包实验记录](docs/benchmarks/2026-12-04-handoff/README.md)已并入。课程批处理使用独立的 [course_scanner](backend/aegisav/course_scanner.py)，保留成员级覆盖、断点校验与审计。Web 仍使用原扫描流程，报告页可展示带覆盖字段的报告。已有便携包未重新发布。

在已有隔离 Ubuntu 的非特权课程环境中，使用已安装的后端或将仓库的 `backend` 加入 `PYTHONPATH`。课程入口依赖本地隔离检查、libarchive 和健康的 ClamAV。默认仅对有效 PE 运行 YARA。选择 `AEGISAV_RULE_PROFILE=multiformat` 可启用多格式档，或单独设置 `AEGISAV_ENABLE_GENERIC_YARA=1` 复测队友的 5 条通用候选规则。两者互斥。原交接脚本依赖队友的专用服务路径，请勿直接套用到其他虚拟机。

```sh
PYTHONPATH=backend AEGISAV_RULE_PROFILE=multiformat python -B course-runtime/scan.py benign-control.zip new-report /path/to/protected-password-file
python quality/audit_members.py new-report/members.jsonl --output audit.json
```

Web 服务启动时默认把当前规则档编译一次，扫描进程独立校验并加载本次启动生成的 YARA-X 规则包。规则变更后重启服务。显式指定的包优先，设置 `AEGISAV_AUTO_YARA_BUNDLE=0` 后重启可关闭自动打包。见[配对实测与回退说明](docs/PERFORMANCE.md)。

一次性 PE 扫描进程现在并行启动模型和 ClamAV 探测。Windows 的 8 个系统文件配对中，ClamAV 不可用时累计耗时缩短 12.8%，健康时缩短 4.0%，两种场景均无非计时报告差异。见[测量范围与局限](docs/PERFORMANCE.md)。离线自适应延后模型仍需显式开启。通用扫描增加 ELF、LNK 和 RAR 格式提示，不参与恶意判定。已有便携 ZIP 未更新。

可选的 [多格式 YARA 与脚本静态分析](docs/MULTIFORMAT.md) 在报告候选档之上增加 51 条自编规则。覆盖网页解码、脚本跳转、PDF 链接布局、邮件与 ZIP 内容以及 Android 清单和主 DEX 检查。默认配置不变。脚本解析只输出特征类别和行号，解析提示不参与融合。详见 [Malware2023 配对评测](docs/EVALUATION.md)。

Sigma 在公共、课程、报告候选和教材档分别为 24、39、54、78 条。支持进程访问、远程线程及 PDF 阅读器或 Java 运行时创建脚本解释器的检测，详见 [Sysmon 回放](docs/BEHAVIOR_ANALYSIS.md)。隔离 Ubuntu 可显式选择[原生 SSDeep](docs/PERFORMANCE.md#隔离-ubuntu-的原生-ssdeep-候选2026-12-16)。

当前 YARA 规则累计条数为 `public` 246、`course` 336、`report_candidates` 348、`multiformat` 399。教材开发集的 40 个可解析 PE 在此前报告档自编特征规则合集中均有命中。[复测范围、误报对照与耗时](docs/COURSE_GUIDE.md)

工作台和 API 默认接收 PE、PDF。在 PowerShell 中执行 `$env:AEGISAV_INCLUDE_OTHER='1'` 后从同一窗口启动开发服务，可对脚本、网页、压缩包等非空文件做通用静态扫描。设为 `'0'` 并重启可恢复默认范围。工作台读取 `/v1/engines` 的 `task_limits.include_other`，上传请求不能更改范围。

通用报告标记为 `file_format=other`，使用 SHA-256、模糊哈希、YARA-X 和 ClamAV。PE 模型标记为不适用，统计页计算引擎耗时时排除不适用项。以 MZ 开头的文件仍须通过 PE 校验。压缩包按整文件提交，内部扫描能力受引擎和资源限制，不能保证覆盖每个成员。真实恶意样本只在既有隔离 VM 内静态评测。

Windows 工作台会提前载入一个待命扫描进程，每个进程仍只扫描一个文件。内存紧张时可设 `$env:AEGISAV_SCAN_STANDBY='0'` 后启动服务，见[预热实测](docs/PERFORMANCE.md#windows-预热扫描进程与节流关闭2026-12-29)。

批量扫描可另设 `$env:AEGISAV_NON_PE_WORKERS='2'` 后启动服务。相邻两个不重复、各不超过 1 MiB 的受支持非 PE 文件可并行扫描。单文件仍用独立进程。默认值 `'1'` 为串行。并行可能增加峰值内存和单项等待时间，见[批量实测](docs/PERFORMANCE.md#小型非-pe-文件并行扫描2026-12-12)。

扫描工作台、API 和离线 ZIP64 抽样已接入 PDF。PDF 使用哈希、YARA-X 和 ClamAV，PE 模型显示为不适用。
同一归档 80 个冻结条目中完成了 27 个 PE、43 个 PDF 的扫描。复测的 27 对 PE 完整报告除计时外一致。
数据角色、逐引擎结果与扫描效率见[混合格式评测](docs/EVALUATION.md#pepdf-混合扫描2026-12-11)。
后续复测了 32 个新归档索引，并让 Worker 提前拒绝未知格式。Windows 的 PE/PDF 混合任务 P50 为 7.10→5.00 秒。
PDF 链接密度候选在正常 RFC 文档上产生告警，已淘汰。参见[新索引开发循环](docs/EVALUATION.md#新索引开发循环2026-12-11)。
离线归档工具新增显式 `--include-other`，可在隔离 VM 内评测通用静态引擎对其他格式的覆盖。
开发回放在此前排除的 HTML 上取得 1 项 ClamAV 告警。[格式扩充评测](docs/EVALUATION.md#隔离归档扩充格式2026-12-11)
归档复测支持 `--indices-file`，按归档 SHA-256 和原顺序复用同批索引。[复现说明](vm/SAMPLE_WORKFLOW.md#zip64-开发抽样)
已完成 29 项 Win64 路由配对和评测计数修复。12 个新签名对照两臂均无告警，历史 298 项汇总已按原输入复现。
[路由与计数验证](docs/EVALUATION.md#win64-路由配对与计数校验2026-12-11)

## 2026-12-10 Worker 性能候选

已同步远端 main `49fb037` 及队友兼容分支 `11b4be2`，保留深色仪表盘、课程规则分档和评测证据能力。
本轮补齐**实际受限 Worker 的可选 YARA 编译包加载**，默认仍编译源码；模型、阈值、规则与稳定便携包保持原样。
已有离线 VM 的 20 个历史开发文件完成 80 对配对，除计时外报告一致；默认档 Worker P50 为 4.094→2.701 秒。
这些文件包含已知误报和漏检，不能作为新增独立准确率证据，也不能与历史 298 个身份相加。
启用、回退、测量口径及本轮完整结果见[性能说明](docs/PERFORMANCE.md)。后端回归 595 passed / 2 skipped。
以下日期段落保留各自当时的交付状态，不能代替本段的当前核对。

## 2026-12-02 兼容远端49fb037

当前开发基线已更新到49fb037，保留先前全部课程与质量增量。解决行为引擎/页面/类型3处冲突，保留缓存、档位、来源类型及新增v2覆盖字段。Sigma三档14/29/41；后端590通过2跳过，审查66通过；Next16.4.6类型检查及构建通过。尚未提交/推送或合并主线。详见 `quality/next_stage/COMPATIBILITY_20261202.md`。

## 2026-12-01 本机准入复核补充

新增审查包已按增量合入独立分支。源码绑定修复及验证见 `quality/next_stage/LOCAL_REVIEW.md`。当前候选 YARA **973**（历史974误计一条注释声明）、Sigma40；新增启用0。Windows专项66通过，后端受影响回归191通过。原界面、引擎、规则源码、依赖与默认启用档不变；历史545/2不是本轮重跑。

# AegisAV

## 当前开发候选 2026年12月1日

证据质量增量已接入。完整回归545通过、2跳过；YARA为246/256/266，Sigma为2/17/29（新增4条报告截图身份，非泛化行为特征）。ClamAV1.5.5/库28197已在本机私有回环组件中就绪，当前4/5引擎可用，ML仍缺原冻结资产。公开隔离候选974 YARA与40 Sigma未默认启用；10个微软签名工具只是窄小良性对照，真实课程/VirusShare/真实日志本轮未新扫。

当前验收入口：[矩阵](ACCEPTANCE_MATRIX.json)、[本轮验证](VERIFICATION.txt)、[继续开发交接](quality/next_stage/HANDOFF.md)。历史记录保留，旧环境阻塞描述不代替当前状态；最终验收仍未通过。本轮不合并、不推送。

面向课程实验和研究的 **多格式静态检测与离线行为证据平台**。PDF 和通用文件支持位于开发候选源码。
程序名为 AegisAV，GitHub 仓库名为 [Skylar-Jiang/AgeisAV](https://github.com/Skylar-Jiang/AgeisAV)。

**状态核对：2026-11-26；最近一轮检测流水线实验：2026-11-26。**
已有可运行的软件、课程工具和独立便携候选；独立恶意检出率、低误报率与跨家族泛化仍待验证。
本项目提供静态分析和离线日志回放，不是实时防护、自动隔离清除或运行恶意软件的动态沙箱。

## 当前版本与交付状态

| 对象 | 当前状态 | 接手时需要注意 |
| --- | --- | --- |
| `main` 源码 | 已集成多引擎平台、Web 工作台、课程 CLI 和经过验证的优化代码 | 源码安装版本字段仍为 `0.2.0`，不等于当前源码与旧 ZIP 完全相同 |
| Windows `0.2.0` ZIP | 保留的稳定便携基线 | 内置 Python 与编译前端；新课程 CLI 和后续优化没有自动回填该包 |
| Windows `0.2.1rc1` ZIP | 独立原生 SSDeep 发布候选，已有便携运行、故障、恢复和回退证据 | **不是正式 `0.2.1`**；未覆盖稳定包，仍需目标课程电脑验收与正式字节封板 |
| 原生 SSDeep | 已完成完整哈希、报告、ABI、进程限制和便携候选验证 | 稳定源码默认仍为 Python；原生后端必须显式选择并提供经过核验的 DLL |
| YARA 编译结果复用 | 2026-11-01 显式工程候选 | 默认仍编译源码；候选要求外部固定摘要，尚未默认启用或装入原 RC ZIP |
| 模型与阈值研究 | 生产配置保持冻结，研究候选单独保存 | 粗化模型、降低分箱候选已因开发检出退化被淘汰，不能重新当作已上线改进 |

便携包是维护者保留的本地交付物，**公开 Git 源码不附带 ZIP、私有模型、样本、报告数据库或 VM**。
首次克隆可以运行基础引擎和无害测试；完整五引擎需要另行配置外置组件。
版本证据见 [发布状态](docs/DELIVERY_RUNBOOK.md#release)，配对速度与退化见 [性能结果](docs/PERFORMANCE.md)。

后续开发从 `main` 创建新的功能分支；不要将带私有研究历史的本地分支直接推送或合入公开仓库。
旧私有历史导出器及一次性采集/诊断脚本已退役；需要追溯时从 Git 历史恢复，不能将私有历史直接推送到公开仓库。

## 已有功能

| 模块 | 已实现能力 | 边界 |
| --- | --- | --- |
| PE 基础分析 | 文件有效性/截断检查，SHA-256、TLSH、SSDeep；教学导出可包含文件头、节、导入/导出与可疑字符串线索 | 只解析字节，不加载或执行输入 PE；单文件上限 16 MiB |
| 五引擎静态扫描 | SHA-256 精确参考、TLSH/SSDeep 相似度、246 条带来源的 YARA-X 规则、ClamAV、EMBER2024 LightGBM | 规则/指纹覆盖有限；ClamAV 和 ML 为外置可选组件 |
| PDF 静态扫描 | 根据文件起始处的 PDF 版本头识别，复用哈希、YARA-X 和 ClamAV | PE 模型报告为不适用。仅按字节扫描，规则的 PDF 覆盖有限 |
| Web 工作台 | 扫描工作台、态势总览（检测来源图）、批量任务、进度、取消、详情、报告导出、历史、规则/模型只读状态和统计 | 全部数据来自本机服务；真实请求失败不会替换为演示结果 |
| FastAPI 与任务管理 | 本地密钥/会话认证、回环/同源校验、版本化缓存、有界队列、独立扫描进程树、超时和取消 | 本地使用，不作为公网多用户服务部署；进程配额不等于网络/文件系统沙箱 |
| SQLite 持久化 | 静态任务和行为报告保存、历史查询、重启恢复、容量与备份支持 | 上传 PE 字节只在内存；中断任务需重新提交，不会自动续扫 |
| 离线行为分析 | Sysmon XML / 规范 JSON / Winlogbeat JSONL、24 条 Sigma（22 条项目自编 + 2 条 SigmaHQ）、进程/注册表/文件/远程线程/进程篡改规则、五类跨事件关联与同哈希静态证据对照 | 自编规则为实验状态、待真实课程日志验证；EVTX 可用 [Windows 工具](vm/Export-SysmonLog.ps1) 转为 XML，无自动采集或真实恶意动态执行 |
| 教学静态报告 | 五样本证据导入、新输入的有界静态解析、Markdown/JSON 导出、Defender 证据引用与缺项记录 | 历史截图和本轮计算分开；没有提供的证据不会伪造为完成 |
| VirusTotal 批量查询 | 独立 SHA-256 CLI，离线缓存、显式在线 GET、限流/退避、超时、续跑、原始 JSON、完整性校验和失败审计 | 只按哈希取报告，不上传或下载样本本体，不接入本地检测裁决 |
| CVERC 材料导入 | 人工报告、来源声明、身份与文件摘要检查 | 当前未启用在线 API；以 VT 为主要查询路线，国家平台缺口单独记录 |

### 检测结果怎样解释

- 只有来源与标签经审定的精确哈希命中可直接支持 `malicious` / `benign` 裁决。
- 模糊哈希、YARA、ClamAV 或 ML 告警产生可疑证据；模型分数不等于校准概率。
- 全部未命中仍可为 `undetermined`，不能表述为“保证安全”。
- `unavailable`、`error`、`timeout`、`not_applicable` 是独立状态，不能当作阴性。
- 以实际 `GET /v1/engines` 为准；仓库有五个适配器，不代表当前机器五个引擎都健康。

## 从源码启动

主要已验平台为 Windows 11 x64 普通用户。需要 Git、Python 3.12、Node.js **20.9 或以上**及 npm。
Node/npm 用于源码前端构建；便携包终端用户无需自行安装 Python 或 Node。

```powershell
git clone https://github.com/Skylar-Jiang/AgeisAV.git
cd AgeisAV

py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-win-py312.txt
.\.venv\Scripts\python.exe -m pip install -e . --no-deps

npm --prefix frontend ci
npm --prefix frontend run build

.\.venv\Scripts\python.exe -m experiments.serve_local
```

访问 <http://127.0.0.1:3417/>，按启动日志给出的文件位置读取本机私有访问密钥并连接。
密钥保存在仓库外，不写进前端、URL、提交或报告。启动器只绑定回环；可用 `--port` 选择其他端口。
上述启动器统一托管 API 与构建后的前端，不需要再同时启动占用同一端口的前端开发服务器。

首次克隆缺少 ML 或 ClamAV 时会明确弃权，其他可用引擎仍可工作。
ML 的独立解释器、合法取得的模型和冻结 registry 按 [ML 集成说明](docs/DELIVERY_RUNBOOK.md#ml) 配置；
ClamAV 通过本机 `127.0.0.1:3310` 连接已有 sidecar，见 [Windows ClamAV 方案](docs/DELIVERY_RUNBOOK.md)。
不要把研究用完整 VM 工具当作通用安装器直接运行。

### 使用已有便携包

取得维护者提供的完整 ZIP 及配套摘要后，解压并运行 `Verify-Package.cmd`，再双击 `Start-AegisAV.cmd`。
首次用 `Access-Key.cmd` 读取本机密钥，停止时运行 `Stop-AegisAV.cmd`。
模型、ML 环境、ClamAV 和签名库仍是外置组件；核心 ZIP 不承诺开箱完整五引擎。
详见 [用户手册](docs/USER_GUIDE.md) 和 [部署/故障排除](docs/DELIVERY_RUNBOOK.md)。

## API 与命令行入口

| 入口 | 用途 |
| --- | --- |
| `POST /v1/scan` | 原始 PE 字节单文件扫描，最多 16 MiB |
| `POST /v1/scan/batch` | 同步 Base64 批量扫描，1–20 项 |
| `POST /v1/tasks` | 提交含 `name` / `content_base64` 的异步批量任务 |
| `GET /v1/tasks`、`GET /v1/tasks/{id}` | 历史、状态和报告 |
| `POST /v1/tasks/{id}/cancel` | 取消并终止本次拥有的扫描进程树 |
| `GET /v1/engines`、`GET /v1/statistics` | 实际引擎可用性与运行统计 |

行为接口与会话接口、请求示例及任务可靠性见 [系统设计](docs/SYSTEM_DESIGN.md) 和 [行为模块](docs/BEHAVIOR_ANALYSIS.md)。
接口需要本地认证，不要将私有访问密钥或 VT 凭据放进命令行参数。

独立工具无需启动网页服务：

```powershell
# 查询 CLI；默认离线，只有 --live 才允许访问 VT 报告端点
.\.venv\Scripts\python.exe -m aegisav.hash_query --help

# 教学静态导出；此示例仅解析已安装的良性 notepad，不执行它
.\.venv\Scripts\python.exe -m aegisav.teaching_cli analyze C:/Windows/System32/notepad.exe `
  --benign-control --source "installed Windows benign control" --output artifacts/teaching-notepad-report

# YARA 规则与元数据校验
.\.venv\Scripts\python.exe -m aegisav.rules_cli --rules rules/yara --metadata rules/yara/metadata.json

# 查看离线行为回放 CLI；内含无害 JSON 夹具
.\.venv\Scripts\python.exe -m aegisav.behavior_cli --help
```

在线 VT 仅从受保护进程环境读取 `VT_API_KEY`（兼容 `VIRUSTOTAL_API_KEY`）。已有报告优先离线导入，
续跑使用原输出目录与 `--resume`；404、限流和查不到的报告保持真实状态。
用法与合规边界见 [SHA 查询说明](docs/COURSE_HASH_QUERY.md)，教学导出见 [静态报告说明](docs/COURSE_GUIDE.md)。

## 课程交付与接手材料

已有五份历史教学静态报告的证据整理、107 张图片引用，以及教师 100 条 SHA-256 的 VT 缓存校验和导出。
这些材料是**私有历史证据**，没有纳入公开仓库，不代表本轮重新扫描了五个恶意 PE 或重新查询了 100 次 VT。
CVERC 的 100 份真实报告仍未补齐；现有阻塞记录不是检测报告。
历史两条 Sigma 的八个无害合成案例用于功能验收；当前默认档有 24 条，其中 22 条为项目自编实验规则，映射 Sysmon Event 1/8/10/11/13/25。新增合成用例不作为真实恶意检出率，既有 ZIP 未更新。当前覆盖和上传示例见 [行为分析](docs/BEHAVIOR_ANALYSIS.md)。

接手时另行取得以下合法授权材料，不要向公开 Git 上传：

| 材料 | 用途与核对点 |
| --- | --- |
| 模型权重、registry、独立 ML 环境配置 | 缺失则 ML 弃权；核对文件摘要、实现版本和冻结阈值 |
| ClamAV runtime、签名库与来源记录 | 核对版本和实际健康状态；签名过期与缺库应单独记录 |
| 原 `0.2.0` / `0.2.1rc1` ZIP、摘要及验收记录 | 区分源码与包内字节；保留分目录回退方案 |
| 教师哈希清单、VT 原始 JSON、五样本来源/截图/Defender 证据 | 补身份绑定、缺项和最终报告；不以模板或自动转录伪装新检测 |
| 私有报告数据库与备份 | 含敏感路径/事件，按部署说明迁移；不要只复制运行中的 SQLite 主文件 |
| 已有隔离 VM 与快照说明 | 原始恶意 PE 仅在该授权环境内静态处理；禁止搬到 Windows/WSL 或执行 |

逐项验收、静态导出、Sigma 实验和演示统一见 [课程指南](docs/COURSE_GUIDE.md)。
雨课堂提交、个人账号状态和最终人工确认不由仓库自动完成。

## 评测现状与下一步

已有 480,000 行 FIT 特征和重复用于选型的 40,000 行开发验证，以及少量已观察恶意代理/良性控制。
它们不能当作新的独立最终集；当前没有足够证据宣称总体准确率、低 FPR 达标或跨家族泛化。
7-Zip、SQLite、singlefilehost 的误报与 Emotet 关联漏检仍需开发分析和独立确认。
“20 万原始 PE”没有完成，也不作为现有两个课程章节交付的前置硬门槛。

近期工程结果分开看待：

- Windows 签出保留源码原始字节，避免 ML 适配器被换行转换后弃权；缓存探针简化的小文件 HTTP P50 观察下降约 2.3%（ClamAV 不可用分层），详见性能证据。

- 大文件哈希与引擎重叠已进入默认源码，旧稳定 ZIP 没有自动更新。
- 原生 SSDeep 已进入独立 `0.2.1rc1`；报告与故障验证不等于恶意检测准确率证明。
- YARA bundle 候选的健康 ClamAV 小文件 P50 为 2.656→1.925 秒，但不可用场景的大文件吞吐下降 10.7%，因此未默认启用。
- 粗化模型、同容量低分箱及强 L2 候选已淘汰，不以推理变快掩盖低误报预算下的检出损失。

优先继续：解释大文件 ML 特征提取波动、验证独立便携候选及目标机器首次运行、补可信标签与来源/家族/时间/训练泄漏审计。
影响判断的模型、阈值或融合变更仍需更严格证据。近期工程结果见 [性能](docs/PERFORMANCE.md)，数据角色及模型实验见 [评测](docs/EVALUATION.md)；不同实验的耗时不能混池或相乘。

## 目录与验证

```text
backend/aegisav/   扫描、隔离进程、API、SQLite、行为分析与课程 CLI
backend/tests/     无害夹具及自动化回归
frontend/          Next.js / React / TypeScript 静态前端（深色仪表盘主题）
rules/             参考哈希、带来源的 YARA 和 Sigma 规则
distribution/      便携启动脚本、运行时锁定和第三方许可
experiments/       评测、构建与显式候选工具；不是全部都应直接运行
vm/                既有隔离环境的静态工具、审计边界与测试依赖；先审查
docs/              按主题维护的现行文档、课程指南与必要聚合证据
models/ artifacts/ output/  本地私有资产与结果，公开 Git 不附带
```

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m pytest -q
npm --prefix frontend run typecheck
```

完整回归需先安装 `.[test]`，其中包括加密归档无害夹具需要的 `pyzipper`；基础启动依赖不包含所有测试依赖。
公开分发缺少私有模型/归档时，相关测试会明确跳过；应查看原因，不将跳过记为检测成功。
完整文档入口见 [docs/README](docs/README.md)。旧阶段报告和一次性工具已合并或退役，可通过 Git 快照恢复。前端检查的新结果写入被忽略的 `output/`，不再追加到正式文档目录。

更多入口：[用户手册与限制](docs/USER_GUIDE.md) · [系统设计](docs/SYSTEM_DESIGN.md) · [文档索引](docs/README.md)。
第三方许可按各自文件保留；AegisAV 自身尚未指定统一开源许可证，不把所有内容默认标为 MIT，模型再分发需另行确认授权。

## 课程质量增量候选（ea66a72）
本包不是正式发布。见 `QUALITY_ACCEPTANCE.json`、`DETECTION_COVERAGE.json`、`MISSING_INPUTS.txt` 和 `quality/REPRODUCE.md`；静态默认 public，课程候选需显式配置。2026-11-30 本机已补成 Next.js 16.4.6 更新与锁文件、完整后端 518 通过 / 2 跳过、三档 YARA 编译、前端类型检查与生产构建；官方生产依赖审计已知漏洞总数为 0。详见 `HOST_VALIDATION.json`。真实课程样本/日志、VirusShare 与正式良性评测、公开规则扩容和最终报告仍待验收；这仍是候选，不是全要求完成版。


## 2026-12-01 offline admission review
New declaration-level quarantine audit and course coverage audit; 25 new tests + 15 existing evidence-audit tests passed. No scanner/rules/GUI changes, new sample scans or activation. See quality/next_stage/ADMISSION_REVIEW.md and quality/evidence/admission_review/. Historical Windows full regression retained, not rerun here.
