# 受控导入与结果导出

## 顶层 ZIP 遍历与断点恢复

新增 `vm.archive_scan` 用于已有离线 Ubuntu 实验机。它按目录顺序遍历同一个 ZIP 的全部顶层文件，
每 16 项复用原有受限扫描通道，默认单 Worker。单文件上限 16 MiB、每块读取上限 256 MiB，
每次命令默认最多运行 600 秒。超过限制或读取失败的项保留状态和原因。
嵌套归档按容器字节扫描，内部文件没有逐项枚举，因此顶层遍历完成不能代表嵌套文件全部覆盖。

在客体源码根目录、使用已安装依赖的 Python 执行。保留实验机现有 CPU 限额。
如需单独限制这个命令，可在可用的用户 systemd 会话中使用以下 10% CPU 配置。
路径替换为客体内已有文件，口令文件按原规程设置为本人所有且权限 600。
口令文件使用单行内容，可带一个 LF 或 CRLF 行尾；口令前后空格保留。

```bash
export PYTHONPATH="$PWD/backend"
systemd-run --user --scope -p CPUQuota=10% -p Nice=19 \
  python -B -m vm.archive_scan /absolute/path/input.zip /absolute/path/scan.sqlite3 \
  --password-file /absolute/path/archive-password --seconds 600
```

再次执行时加 `--resume`，只处理尚未记录的成员。首轮遍历结束后，可显式重试覆盖缺口。

```bash
python -B -m vm.archive_scan /absolute/path/input.zip /absolute/path/scan.sqlite3 \
  --password-file /absolute/path/archive-password --resume --retry-failures \
  --max-attempts 2 --export /absolute/path/latest-results.jsonl
```

每项尝试和最新结果在同一 SQLite 事务中提交。中断后保留已提交项，最多丢失正在处理的项。
成功摘要跨块复用，重复记录关联到已提交的成功索引。引擎超时、错误或不可用的报告继续计入覆盖缺口，
不会作为成功结果去重。重试默认限制为每项累计两次，历史尝试留在数据库的 `attempts` 表中。
同一数据库拒绝并发运行，归档、源码、规则、模型资产或配置变化会拒绝复用。
每次启动完整校验归档摘要。旧版递归扫描报告的成员标识不同，应保留旧报告并使用新的断点文件。

输出中的 `traversal_complete` 表示顶层文件均有记录，`coverage_complete` 还要求这些记录没有处理缺口。
它们描述处理覆盖，独立标签与检出效果仍需另行评估。导出文件末行应含 `export_complete=true`，
缺少末行表示导出中断。数据库和导出只包含索引、摘要、状态及缩减报告。
原生 ZIP 读取沿用本文件的构建与验收步骤，给命令追加 `--zip-reader-sha256` 和受信摘要即可启用。

低负载检测可同时使用已验证的 YARA 编译包和显式原生 SSDeep 后端。Linux 原生候选使用
`experiments.build_native_ssdeep --target linux-x64` 构建，保留生成的摘要、ABI、源码摘要和许可证。
安装到客体源码根目录下的 `native/`，资产及父目录由 root 所有，组和其他用户均无写权限。
加载要求非 root 的受监督 Worker、有限地址空间、x86-64 ELF、正确 ABI 和代码树内相同 C 源码摘要。

```bash
python -m experiments.build_native_ssdeep --compiler /usr/bin/cc --target linux-x64 --output artifacts/native-linux-new
```

模型、规则和原生资产验收通过后，在启动扫描前设置 `AEGISAV_MODEL_DIR`、`AEGISAV_ML_PYTHON`、
`AEGISAV_ML_PROFILE=general`、`AEGISAV_SSDEEP_BACKEND=native`、`AEGISAV_YARA_BUNDLE`
和对应的 `AEGISAV_YARA_BUNDLE_SHA256`，并使用 `--require-ml-ready`。
`worker_stages` 记录运行时导入、扫描器建立、YARA 加载或编译耗时，其中扫描器建立时间包含 YARA。
各引擎另有 `elapsed_ms`，ML 报告还保存特征提取和预测耗时。阶段时间可能重叠，批次吞吐使用墙钟计算。
超时原因分别记录 `session_deadline_exceeded` 和 `worker_deadline_exceeded`，便于区分会话预算和单文件问题。

当前实验机已验证的部署为 `/opt/aegisav-ml-ready-20261217`，与旧源码和旧断点分开保存。
先载入该部署的资产配置，再使用基础扫描 Python，保持单 Worker 和 CPU 限额。
下面只示例运行方式；归档和口令路径沿用客体内已核验的原件，断点及导出路径须新建。

```bash
source /opt/aegisav-ml-ready-20261217/scan-env.sh
systemd-run --user --scope -p CPUQuota=10% -p Nice=19 \
  /opt/aegisav-course/.venv/bin/python -B -m vm.archive_scan \
  /absolute/path/input.zip /absolute/path/new-scan.sqlite3 \
  --require-ml-ready --workers 1 --seconds 600 \
  --password-file /absolute/path/archive-password --export /absolute/path/new-results.jsonl
```

若客体没有可用的用户 systemd 会话，按既有受控系统服务方式以实验用户运行相同命令，
保留 `CPUQuota=10%`、`Nice=19` 和隔离检查。专用 ClamAV 服务也需保留 CPU 限额。
部署配置不修改系统 Python；扫描器 Python 和独立 ML Python 使用不同路径。

## 适用范围与历史来源

本规程保留既有静态分析通道与安全限制。2026-10-03 历史实验使用用户已有加密归档，主机未下载、解包、运行或另存其样本；归档直接进入已验证隔离的专用 VM，客户机也只做静态扫描。2026-11-25 文件整理没有重新执行这些步骤或核验现时 VM 状态。

2026-10-03 已验证 VMware Tools 非特权账户在完全离线状态下的无害文件往返、良性 PE 静态扫描、真实归档静态读取及只导出结构化结果。仍须每次用 `Test-OfflineGuestOps.ps1` 验证，不能因为 Tools 显示 running 就推定隔离通过。

## 良性开发与更新

1. 确认专用 VM 中没有真实样本；若曾导入，先关机恢复经过验证的干净基线。确认 `vmcli Power query` 为 off，而非 suspended。
2. 工具/签名准备可使用 NAT；只在这一阶段执行 freshclam。保存 `sigtool --info` 的版本、签名数、校验结果和数据库日期，关闭 freshclam 后冻结版本。
3. 关机切换 Host-only，启动后确认只有 vmnet1 链路路由、没有默认路由。SSH 用专用密钥和固定 known_hosts 核对客户机，不自动接受新主机密钥。
4. 导入预先核验的良性文件及清单。清单保存 SHA-256、出处、签名者、标签依据和测试划分；在客户机再次核对内容 SHA-256 和 PE 完整性，文件不执行。
5. clamd 重启后要确认 VERSION 探针成功、YARA 规则已加载，再开始完整实验。加载期间的 unavailable 与扫描超时分别保留，不能计为阴性或用热缓存重扫覆盖。
6. 只导出 JSON 结果和清单；良性样本不提交 Git。记录规则/数据库版本、完整命令、缓存层、硬件、失败项和原始结果校验值。

## 离线管理验证

1. 真正关机，执行 `Manage-VM.ps1 -Action Offline` 和 `CheckOffline`；启动后确认无客户机 IP、共享目录列表为空，VMX 禁用全部 NIC、HGFS、剪贴板、拖放、USB 和 VMCI。
2. 用控制台截图核对本次 boot 的客户机报告。客户机只允许 loopback、无 IPv4/IPv6 路由、无 HGFS 挂载。查询工具缺失或一般查询失败必须拒绝；HGFS 的明确关闭诊断需与主机关闭设置一致。
3. 执行 `Test-OfflineGuestOps.ps1`。它导入新生成的无害文本，客户机重新计算 SHA-256 并重新运行隔离检查，经 Tools 导出两个文本结果。摘要必须相同，检查必须 PASS；不开放网络、共享或剪贴板来使操作通过。
4. 保存导入摘要、导出摘要、检查报告、boot ID、VMX 状态、Tools 状态和截图。未完成这些证据时，真实样本步骤不执行。

## 用户已有归档的静态分析（历史已执行流程）

1. 在良性 Host-only 准备阶段，将可信项目源码打包为 `static-guest-tools.tar.gz` 送到 `/home/ubuntu`，运行 `Install-StaticTools.sh`，安装 root 所有的只读扫描代码。准备专用非特权账户；真正关机，切换 Offline 并建立经过恢复验证的干净快照。
2. `Analyze-OfflineArchive.ps1 -SourceArchive <用户已有归档> -ArchivePassword <SecureString>` 先重复离线 VMX/客户机检查与无害往返。失败即停止；不临时恢复 SSH、网卡、共享、剪贴板或拖放。
3. 宿主机只对外层 ZIP 计算摘要，通过 Tools 直接复制到新建的客户机私人目录。程序只接受已有 ZIP，最大 128 MiB；不在宿主机读取归档成员、暂存副本或下载真实样本。
4. 客户机重新核对归档 SHA-256、隔离 PASS 和 clamd VERSION。非 root 程序递归读取 ZIP 内存字节，最多 8 层、2000 项（包括目录）、累计 512 MiB，单项最多 64 MiB；拒绝危险路径和符号链接。修订版在 ZipFile 分配目录对象前核对全部目录头与数量，拒绝 ZIP64/多盘归档；预算耗尽记录跳过。不会写出或执行任何叶文件，ZIP 兼容 EXE 仍按完整文件扫描，不递归其内部资源。错误密码/不支持的加密/损坏成员记录为 `read_or_password_error`，不猜测密码。
5. 扫描进程关闭 core dump，地址空间上限 1.5 GiB、CPU 1800 秒、输出文件上限 2 MiB。主机导出固定位置的 JSON/摘要，核对大小、SHA-256、归档身份、完成标志及字段白名单；状态、数值、证据长度均有约束，拒绝额外载荷字段。不导出归档、原始叶文件或样本字节。
6. 只用样本 SHA-256 关联冻结的独立标签参考；它不能进入检测数据库。保存报告后关机恢复干净基线，核对新的 boot ID 和隔离 PASS，才可再进入良性准备阶段。恢复不宣称物理擦除宿主机虚拟盘块；虚拟盘不在宿主机挂载。

本批标签参考来自用户指定的 apicall 已保存 VirusTotal 报告：排除被测 ClamAV/ReversingLabs 后，至少 5 个厂商恶意判定才记 `malicious_proxy`（实际最低 24 个）。2026-10-10 修订标签：RuntimeBroker 为 `unknown`，排除良性/恶意分母；历史签名和零命中不能证明良性。旧批次原标签仅用于追溯。原始来源、许可链和独立人工真值未核实，不能把这些代理标签包装成正式数据集验收。

## 历史五引擎流程（2026-10-10）

当时干净基线为 `clean-tools-ml-off-20261010`，已通过真正关机快照恢复和新 boot
离线检查。包含冻结的 ClamAV daily 28148、246 条审核规则、固定公开 EMBER2024
通用 PE 模型及其 v3 特征代码。`static_archive.py` 生成 schema 2，增加只含摘要的
TLSH/SSDeep 字段及模型分数/固定 0.5 阈值/特征与推理计时。宿主机只接受严格
字段白名单，不导出特征向量、PE 字节或任意异常文本。schema 1 历史报告仍可验证。

`Measure-OfflineBenign.ps1 -Group windows|vendor|expansion` 在同一离线环境重放
root 所有、扫描账户只读的固定清单，逐个核对 SHA，再运行相同的五引擎函数。
应用缓存关闭；失败不当作阴性。新安装文件组属于推定良性候选，不能仅凭签名
称为独立真值，且须结合 EMBER 训练 SHA 重叠记录解释误报观察值。

快照、地址和组件版本仅标识历史实验；使用前必须按 [VM 维护边界](README.md) 重新核对。已退役的安装/编排脚本从 Git 历史追溯，不因历史成功而获得再次执行授权。

## ZIP64 开发抽样

在已经通过本次启动隔离核验的 Ubuntu VM 中，使用非特权扫描账户和冻结的源码、依赖、规则与模型。将已有加密 ZIP 置于该环境的私有目录后，从可信源码根目录运行：

```bash
PYTHONPATH=backend python -B -m vm.zip64_pilot /absolute/path/input.zip /absolute/path/new-results.jsonl --count 24 --seed 20251202
```

加密包在终端隐藏输入密码，自动化可通过 `--password-file` 指向账户私有且权限为 0600 的临时文件。调用方负责用后删除该文件。
入口先限制 ZIP 目录的字节数和项数，再按固定种子抽取最多 32 个条目。逐项在内存中读取，支持常规存储与 Deflate，
复用受限扫描 Worker，单项上限 16 MiB。JSONL 记录归档身份、抽样索引、读解压和 Worker 时间、引擎状态及错误。
同一摘要只对首次成功扫描计数。记录的开发标签默认为 unknown。正式评测需要独立标签、训练和近重复审计及良性对照。

已确认密码后，针对 PE 开发筛查可以显式启用 `--prefix-screen`。没有 `MZ` 前缀的条目记为 `non_pe_prefix`；
这些条目只读前缀，未完整解压和核对 CRC。带 `MZ` 前缀的条目仍须完整读取、校验并交给受限 Worker。
需要归档完整性审计时保留默认完整读取。

混合归档可加入 `--include-pdf --prefix-screen`。PE 和 PDF 候选均保留完整读取和 CRC 检查，
其余前缀记为 `unsupported_prefix`；超限、读取失败和格式以外的排除项应单独计数。
PDF 报告中 LightGBM 状态为 `not_applicable`。

在隔离 VM 内可显式使用 `--include-other`，对单项及批次预算内的成员完整读取并校验 CRC。
此模式包含 PE 和 PDF，其余内容进入同一受限 Worker 的通用静态扫描，报告格式记为 `other`，
并使用 SHA-256、模糊哈希、YARA-X 和 ClamAV。PE 模型显示为 `not_applicable`。
该选项要求完整读取，与 `--prefix-screen` 互斥。APK、ZIP 等容器仅覆盖已启用引擎在其资源预算内可见的内容。

可另加 `--scan-invalid-pe`。带 MZ 前缀但未通过 PE 校验的条目继续接受哈希、YARA-X 和 ClamAV 静态检查，
成功取得报告时记录 `file_format=invalid_pe` 及 `report.pe_validation=failed`，LightGBM 显示不适用。
统计时将其单列，不能归入有效 PE。默认仍拒绝无效 PE，配置错误和 Worker 故障仍走原有失败路径。

### 按归档目录规划覆盖

`python -m vm.plan_archive /absolute/path/input.zip /absolute/path/new-plan` 只解析目录并计算归档摘要。
无需密码，不解压成员。输出目录必须不存在。每个 `selection-*.json` 最多包含四批，每批最多 32 项，
合计解压预算不超过 256 MiB。空项、超限项和不支持项在 `plan.json` 中按索引列出，不导出文件名。
目录检查不能验证密码、CRC 或实际可读性。规划数量不计入已扫数量。

只有在既有隔离 VM 中持有摘要一致的完整归档时，才能直接使用该选择文件。例如：

```bash
AEGISAV_RULE_PROFILE=multiformat PYTHONPATH=backend python -B -m vm.zip64_pilot /absolute/path/input.zip /absolute/path/new-results-0000.jsonl --indices-file /absolute/path/new-plan/selection-0000.json --include-other --scan-invalid-pe --workers 2
```

只传输了部分密文的稀疏投影有自己的摘要，必须按该投影实际包含的索引另行生成选择文件。
保留原归档摘要与索引映射，不能将完整归档的选择文件或校验凭据套用到投影。

配对复测可将上一份 JSONL 的首行保存成独立 JSON，并以 `--indices-file` 重放同一顺序。
单批重放会核对归档 SHA-256，支持 1–32 个有效且互异的文件索引，使用新的输出路径。

```bash
head -n 1 /absolute/path/baseline.jsonl > /absolute/path/selection.json
PYTHONPATH=backend python -B -m vm.zip64_pilot /absolute/path/input.zip /absolute/path/paired.jsonl --indices-file /absolute/path/selection.json --include-other
```

配对时沿用原批次的格式参数和引擎配置。同一选择文件可以用于新候选和冻结基线。

连续批次可重复指定 `--indices-file`。同一进程通过一个打开的归档句柄计算一次完整 SHA-256，
所有清单必须绑定同一摘要且索引互不重叠。每次新启动仍会重新校验。下例按 A、B 的顺序写入同一份结果。

```bash
PYTHONPATH=backend python -B -m vm.zip64_pilot /absolute/path/input.zip /absolute/path/two-batches.jsonl --indices-file /absolute/path/a.json --indices-file /absolute/path/b.json --include-other --workers 2
```

一次最多 4 批，每批 1–32 项。合并后共享 256 MiB 解压预算、600 秒扫描时限和成功摘要去重集合。
多批首行使用 schema 2，`batch_sizes` 记录各批长度，`sample_indices` 保留完整顺序，首行可再次直接重放。
归档大小、修改时间或状态变更时间在校验过程中变化会中止扫描，扫描期间变化会令末行标记为未完成。

在离线 VM 内可给上述命令追加 `--workers 2`，默认值为 1。并行模式按选择顺序写出结果，
同时最多两个受限扫描进程，其中 PE 最多一个。PE 和其他文件的单进程地址空间上限分别为 2 GiB 和 512 MiB。
后提交的扫描先完成时，可提前为下一项启动独立进程。最多保留 32 项尚未按序写出的任务和结果，遇到重复内容先等前次结果，以便在失败后重试。
慢文件排在首位时，后续已完成的摘要可能延后写盘。进程中断时只以实际落盘记录为准。
每次并行派发前检查客体可用内存，低于 1 GiB 时中止。仅成功完成的摘要参与去重。中断后须检查末行是否完整，
并单独检查 `status_counts`，已写完所有索引仍可能包含读取错误、超时或弃权。

首行 `archive_hash_seconds` 记录整包校验，末行 `batch_seconds` 包含成员读取、扫描和逐行输出。
并行时逐文件耗时有重叠，计算批次吞吐应使用实际完成数除以批次墙钟。完整命令用外部墙钟另计。

末行 `summary` 只在归档稳定且所有索引均已记录时生成。先看 `status_counts` 中的读取错误、超时、跳过和重复项。
汇总只使用 `completed` 行，`format_verdicts` 按格式提示或主格式统计融合结论，
`engine_statuses` 保留每个引擎的错误、不可用及不适用状态。`match_combinations` 统计同时返回
`matched` 的引擎组合，良性哈希也可能命中，`none` 也可能包含弃权。不可据此推断准确率。
`completed_per_second` 含整批失败项占用的时间，Worker 的 P50/P95 取成功任务的最近秩，无成功项时为 null。

若大文件集中在批尾，可在 `--workers 2` 下追加 `--large-first`。它在合并后的选择中优先派发解压大小最大的
8 项，同大小保持原顺序，其余项保持原顺序。所选总大小超过 256 MiB 时沿用原顺序，以免改变预算内成员。
首行 `selection_indices` 保存原顺序，`sample_indices` 为实际派发和输出顺序，保存首行可直接重放实际顺序。
按原批次分组时请用 `batch_sizes` 切分 `selection_indices`，按 `index` 对齐结果。普通运行省略该选项。

与整包输入相比，本轮私有复现使用固定索引对应的加密区段和完整 ZIP 目录创建客体内稀疏投影。原包身份与投影身份分开记录。
投影只覆盖冻结索引，应使用绑定到该投影摘要的索引清单。去除历史索引后抽样的批次仅凭种子和数量无法重放。

### 逐成员覆盖清单

在仓库根目录运行以下命令。原始加密 ZIP 只用于计算摘要和读取目录，成员内容始终留在断网虚拟机。
每个投影目录需保留 `projection-plan.json` 和 `batch-0.json`，扫描文件使用虚拟机中
`zip64_pilot` 输出的完整 JSONL。按需重复 `--batch`，每个版本写入新文件。

```powershell
python -m vm.archive_coverage $archive $outputCsv --batch $projectionA $pilotA --batch $projectionB $pilotB
```

未传批次时只生成目录清单。工具检查归档摘要、投影摘要、索引顺序、成员大小和引擎资产版本，
拒绝重复索引和模型分流批次。只合并可信的本地材料，不验证外部提供的清单是否真实。
`pending` 指本次汇总尚无结果，`size_limit` 等排除项仍在表内。
`full` 和 `without_clamav` 按 evidence-or-v1 的告警条件对同一组引擎输出计数，
后者不能用于推算关闭 ClamAV 的扫描时间。`own_yara` 只计 project 和 course 来源的非提示规则。
`gaps` 记录引擎弃权和失败。缺乏证据时 `no_alert` 不代表良性。
此工具没有导入日志，Sigma 栏统一标为 `no_log_supplied`。保留 CSV 在私有实验目录。
换样或全量评测需补齐对应区段。仅传输加密区段，不转移解密产物。

### 首次校验与重复验证稀疏投影

若受信宿主已经生成加密分片和 `projection-plan.json`，可在生成选择清单时同步计算
完整投影 SHA-256 与稀疏校验值。原始归档的摘要和投影的摘要分别记录，不可混用。
本步骤替代原先只计算投影摘要的步骤。命令不解密成员，不创建完整投影文件。
限 128 个索引、最多 256 个触及的 1 MiB 页。仅用于可信且受保护的本地材料。

```powershell
python -m vm.projection_selection $projectionDir "$projectionDir/batch-0.json"
```

通过既有隔离流程传入加密分片与上述清单，确认清单来自本次受信生成过程且未被改写。
在断网 Linux 客户机按原始偏移还原稀疏投影后执行下列命令。不得使用样本附带的清单或校验值。

```bash
pin=$(python -c 'import json; print(json.load(open("batch-0.json"))["sparse_pin"])')
PYTHONPATH=backend python -B -m vm.zip64_pilot projection.zip first.jsonl --indices-file batch-0.json --sparse-pin "$pin" --include-other --scan-invalid-pe --workers 2
```

若首次扫描前没有受信校验值，使用下面的完整校验路径。

仅适用于既有隔离 Linux 客户机中同一份稀疏投影的反复扫描。默认仍逐字节计算完整 SHA-256。
首次给原命令加 `--record-sparse-pin`，在一次顺序读取中计算完整摘要及复测校验值。确认末行的
`completed` 和 `archive_stable` 均为真，再将首行保存为受信清单，保护它和 `sparse_pin` 免受修改。

```bash
PYTHONPATH=backend python -B -m vm.zip64_pilot projection.zip first.jsonl --indices-file selection.json --record-sparse-pin --include-other --scan-invalid-pe --workers 2
head -n 1 first.jsonl > trusted-header.json
pin=$(python -c 'import json; print(json.load(open("trusted-header.json"))["sparse_pin"])')
PYTHONPATH=backend python -B -m vm.zip64_pilot projection.zip repeat.jsonl --indices-file trusted-header.json --sparse-pin "$pin" --include-other --scan-invalid-pe --workers 2
```

配对时每次使用新的输出文件和相同索引。原命令执行完整融合。追加 `--defer-ml` 可测高告警批次的
延后模型候选。`--adaptive-ml` 默认并行，当本次最近至多 4 份 PE 报告中至少 2 份 ClamAV 命中时，
才对小于 1 MiB 的 MZ 输入启用最多 350 ms 的等待，逐项记录 `report.defer_ml`。需固定处理顺序。
两种候选与仅调用回环 clamd 的 `--clamav-only` 三选一。单引擎模式按文件前缀选取，
不验证 PE 结构，只统计 ClamAV，需用已验证的同批成员对齐。对照进程需要同目录的 `clamav_baseline.py`。
统计时单列 `skipped`、引擎失败和未判定，不得将省去模型的报告视为五引擎全量证据。

复测依据文件系统的 `SEEK_DATA` 跳过空洞，重新检查文件长度、非零 1 MiB 块的位置与摘要，以及绑定的原完整摘要。
`archive_verification=sparse_v1` 表示本次按块复核，`archive_sha256` 沿用首次完整验证的身份。
不要从待检归档或不可信来源接受校验值。校验失败时先检查文件和清单，禁止自动重建基准。文件系统不支持该接口时使用默认完整校验。

### 可选的加密 ZIP 读取加速

仅适用于隔离 Linux 客体的 CPython 3.12 离线评测。默认仍使用标准库。
在同架构可信 Linux 构建环境中仅编译仓库源码，记录产物摘要，随受信代码将库放到客体 `vm/zip_reader.py` 旁。

```bash
gcc -shared -fPIC -O3 -nostdlib -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack vm/zip_reader.c -o vm/libaegis_zip.so
sha256sum vm/libaegis_zip.so
```

将构建时记录的摘要设为 `READER_SHA256`，在客体仓库根目录执行
`python -B -m vm.tests.check_zip_reader "$READER_SHA256"`。通过后给原评测命令追加
`--zip-reader-sha256 "$READER_SHA256"`。校验值来自受信构建，禁止使用归档附带的库或摘要。
首行记录启用的库摘要。去掉参数即可回退。库加载失败会中止，不能将失败视作一次有效测速。

本候选依赖 CPython 私有实现，仅接管传统 ZIP 加密成员通过标准库口令头检查后的字节读取。
解压、长度和完整读取时的 CRC 校验仍由标准库处理，前缀筛查的局限不变。损坏的 DEFLATE 数据计入
`read_error`。不改变 Web 上传路径、PE 检测策略或成员大小限制。

## 后续独立数据集仍需落实的步骤

- 样本必须来自许可及标签可核查的来源，先冻结实验协议和样本批次，核对用户对大规模下载的授权。不能把测试 SHA-256 加入参考库后报告未知样本检出率。
- 新来源需要让原始字节直接进入隔离 VM 存储；当前 Tools 通道只处理用户提供的已有归档，不提供在宿主机下载真实样本的许可。不能用宿主机下载后复制、Windows/WSL 解包、共享目录或临时 SSH 绕过约束。
- 后续可评估用户提供的专用样本虚拟磁盘/离线介质，保持宿主机不挂载、不解包，挂接前确认来源、文件清单和只读策略；具体导入操作及隔离边界需验证后执行。
- 样本区只允许非特权扫描账户访问，扫描程序与配置由管理员维护；不从样本目录执行程序。资源限制错误、超时和解析失败单列为未完成。
- 导出通道只接收约定结构的 JSON：哈希、引擎状态、规则/签名版本、证据和耗时，标签在主机关联独立参考。客户机先生成独立报告，宿主机导出后核验结构、大小和摘要；不导出样本、归档或可执行文件。`static_archive.py --validate-export` 已部署并实测。
- 一批实验结束后软关机，恢复干净基线，再独立核验新 boot 的隔离状态。含真实样本的磁盘不在宿主机挂载，残留处理单独授权。

隔离或来源通道无法验证时，仅暂停真实样本导入与检出实验；良性测试、工具诊断和模型研究准备继续。
