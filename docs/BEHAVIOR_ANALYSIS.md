# Stage F：离线 Windows 行为证据

<a id="coverage-v2"></a>

## 源码规则与离线日志导入

本轮对 17 份公开开发日志（3,694 个事件）回放，新增一条 Mavinject 关联，合计由 4 条增至 5 条。
规则或关联覆盖仍为 8 份。课程档 22 份日志（996 个事件）覆盖 22 份，4 条关联未变。
新增关联与已有的进程创建、远程线程 Sigma 命中可能重合，不能把它们计为多个样本。

当前资产集为 `sigma-offline-v6`，共 **24 条，其中 22 条项目自编 experimental 规则（MIT），两条原样保留的 SigmaHQ test 规则（DRL-1.1）**。下文提及 `sigma-offline-v1`、两规则及旧结果处均为历史记录；既有 0.2.0 / 0.2.1rc1 ZIP 没有更新。

| 检测内容 | Sysmon 事件 | 自编文件前缀 `rules/sigma/aegisav_` |
| --- | --- | --- |
| PDF 阅读器或 Java 运行时创建脚本解释器 | 1 | `document_runtime_script.yml` |
| PowerShell 编码命令参数 | 1 | `powershell_encoded.yml` |
| vssadmin / wmic 删除卷影副本 | 1 | `shadow_delete.yml` |
| PowerShell 关闭 Defender 实时监控参数 | 1 | `defender_disable.yml` |
| 创建任务并引用用户可写目录 | 1 | `scheduled_task.yml` |
| 创建服务并引用用户可写目录 | 1 | `service_create.yml` |
| Regsvr32 远程脚本组件 | 1 | `regsvr32_remote.yml` |
| Mshta 远程或内联脚本 | 1 | `mshta_remote.yml` |
| Office 创建脚本/命令解释器 | 1 | `office_script_child.yml` |
| Rundll32 内联脚本 | 1 | `rundll32_script.yml` |
| Run / RunOnce 设置为脚本或用户可写路径 | 13 | `registry_run.yml` |
| Winlogon Shell / Userinit 设置为可疑路径 | 13 | `registry_winlogon.yml` |
| 启动目录创建可执行文件、脚本或快捷方式 | 11 | `startup_file.yml` |
| BITSAdmin 通过 HTTP(S) 传输脚本 | 1 | `bits_script.yml` |
| 脚本宿主向敏感进程创建远程线程 | 8 | `script_remote_thread.yml` |
| 进程映像被替换 | 25 | `image_replaced.yml` |
| Rundll32 调用 COM 服务转储功能 | 1 | `comsvcs_dump.yml` |
| Mavinject 向运行中进程加载 DLL | 1 | `mavinject_dll.yml` |
| 注册表工具设置用户登录脚本 | 1 | `logon_script.yml` |
| 服务程序路径改为 PowerShell 命令 | 1 | `service_script.yml` |
| Mavinject 向可执行进程创建远程线程 | 8 | `mavinject_thread.yml` |
| 用户目录、临时目录、ProgramData 或 Rundll32 对 LSASS 请求完全访问 | 10 | `sensitive_access.yml` |

v5 与 v4 在同一批 17 份开发日志（3,694 条事件）上比较，规则命中由 7 次增至 11 次，
覆盖日志从 7 份增至 8 份。合并原有跨事件关联后均覆盖 8 份，4 条关联结果不变。
课程档回放 22 份日志（996 条事件）仍命中 32 次，覆盖 22 份。授权诊断工具和应用虚拟化
可能产生类似事件，需结合进程来源复核。以上为日志回放，不能累加到文件检出率中。

v4 与 v3 使用同一关联逻辑回放 17 份按文件内容去重的开发日志（3,694 条事件）。
有 Sigma 命中的日志由 1 份增至 7 份，有规则或关联链的由 5 份增至 8 份。
部分日志来自同一场景的不同导出，不能视为独立样本。另 22 份课程 XML（996 条事件）
均保留原有命中，没有新增。四条新规则仅观察命令行意图，不能证明操作成功。

这是基于常见行为特征编写的项目规则，不是对公开规则改名，也不表示已覆盖课程全部样本。条件采用字符串/布尔子集，可被编码、参数变体、重命名或其他持久化方法绕过；合法维护、安装、宏自动化也可能命中。先复核原事件及上下文，不能用单条信号确认恶意性。

匹配器明确映射 Windows `process_creation → 1`、`registry_set → 13`、`file_event → 11`、`create_remote_thread → 8`、`process_tampering → 25`，不会把 Event 12 删除键或 Event 14 重命名误当作值设置，也不会把文件删除当文件创建。其他已解析事件仍可显示为时间线证据，但没有对应检测规则。映射依据 [Microsoft Sysmon 事件定义](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)，规则 logsource 与 experimental 状态见 [Sigma 官方规则说明](https://sigmahq.io/docs/basics/rules.html)。

报告新增来源类型、规则状态、技术标签、误报说明、适用事件、实际评估事件数及检测覆盖；旧持久报告字段缺失时显示未记录。每份规则按清单摘要校验，逐条保留许可；规则不可用、字段缺失和未观察事件仍与未命中分开。出现 `incomplete` 时仍保留并显示已经命中的信号。静态裁决不变。

### Winlogbeat 与公开日志回放

导入单个 JSON 对象或每行一条的 JSONL / NDJSON，使用顶层 `@timestamp` 和 `winlog` 下的
`event_id`、`computer_name`、`provider_name`、`record_id`、`event_data`。仅匹配
`Microsoft-Windows-Sysmon`。事件 8、10 按来源进程关联，兼容 SourceProcessGUID 和
SourceProcessGuid，字段冲突计入解析错误。试传 `backend/tests/fixtures/sysmon_winlogbeat.jsonl`
可看到 5 条合成事件和 3 条信号。9 和 18 只提供时间线证据。

关联策略 `host-guid-time-v3` 先确定唯一进程，再检查映像冲突。冲突事件保留在时间线，
不归到该进程，也不能结束其生命周期。GUID 已匹配时，兼容仅提供文件名或
`<unknown process>` 的记录。同名但完整路径不同仍拒绝关联。父进程 PID 或映像与
创建记录矛盾时，不建立父子关系。单事件规则仍可独立告警。

与 `18f495b` 配对回放，按输入文件内容去重，17 份规范化日志（默认档，3,694 条事件）
和 22 份课程 XML（课程档，996 条事件）的事件归属、进程、规则命中和行为链均保持一致，
两组各保留 4 条行为链。冲突场景用合成日志验证，回放不提供独立误报率估计。

固定下文 OTRF 版本和规范化输入，与 3419f9b 默认档对比，注册表查询日志 59 条，
告警仍为 0，缺字段事件 33 → 0。BITSAdmin 日志 336 条，告警 0 → 1，缺字段事件
96 → 0。新版受限进程分别耗时约 204 和 219 ms，均正常回收。两份均是开发回放，
没有逐事件恶意标签。未命中不能证明安全。

Windows 下 500 组进程创建与网络连接交替排列，主机相同，每组 GUID 和 PID 唯一。
预载规则，预热两轮，新旧交替 10 轮，分析函数中位耗时 256.3 → 198.7 ms。
事件、进程链和告警相同。未含上传、进程启动和存储。

### 上传与演示

1. 从源码安装依赖、构建并启动服务，打开 `/behavior/`。
2. 选择 `backend/tests/fixtures/sysmon_coverage_synthetic.json` 并点击“分析日志”。这是三条合成描述，不运行其中的命令；预期 3 事件、1 进程、3 条自编规则信号（编码命令、Run 键和启动目录）。
3. 查看“本次检测覆盖”、展开规则并点击“查看证据”，再导出 JSON；报告和历史保存在原本的行为数据库。
4. 真实课程日志从既有隔离 Windows 采集环境导出，不将恶意 PE 搬到日常主机。只需导出日志，不需要为本功能新执行恶意程序。

原生 EVTX 仍需先导出 UTF-8 XML。以下 PowerShell 仅查询采集机已有的 Sysmon 日志，不安装或更改 Sysmon，不运行攻击行为。请在隔离采集机执行，选择新的私有输出文件；需具备读取该日志的权限：

```powershell
$SysmonOutput = 'D:\private-evidence\sysmon-new.xml'
$RecentEvents = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    StartTime = (Get-Date).AddMinutes(-15)
    Id = 1,3,5,6,7,8,9,10,11,12,13,14,17,18,22,23,24,25,26,255
} -MaxEvents 500 -ErrorAction Stop
$SysmonXml = '<Events>' + (($RecentEvents | ForEach-Object { $_.ToXml() }) -join "`n") + '</Events>'
$SysmonBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($SysmonXml)
if ($SysmonBytes.Length -gt 4MB) { throw '日志超过 4 MiB，请缩短时间范围后重新导出。' }
$SysmonStream = [System.IO.File]::Open($SysmonOutput, [System.IO.FileMode]::CreateNew)
try { $SysmonStream.Write($SysmonBytes, 0, $SysmonBytes.Length) } finally { $SysmonStream.Dispose() }
```

父目录须已存在。最多 500 条及 15 分钟窗口只是有界导出；达到上限时应缩短窗口分批导出，不可宣称日志完整。进程链需要相关 Event 1；注册表规则依赖 `TargetObject` / `Details`，Office 子进程规则依赖 `ParentImage`。未采集到相应事件或字段时不会自动补齐。日志中的用户、主机、路径和命令行可能敏感，传回分析前按需脱敏并保留原件及对应关系。

### 功能验证

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests/test_behavior.py backend/tests/test_behavior_coverage.py backend/tests/test_behavior_api.py backend/tests/test_behavior_cli.py backend/tests/test_course_sigma_demo.py -q
npm --prefix frontend run typecheck
```

新增测试为每条自编规则提供阳性、正常操作近似反例、字段缺失和错误事件/来源测试，同时检查 XML/JSON、规则资产篡改、真实 API 保存和受限 CLI。合成验证只能说明这些固定条件及接线工作正常，不能当作真实样本召回率或误报率。

2026-12-01 实际验证：Windows、CPython 3.12.16、`requirements-win-py312.txt` 固定依赖；上述五份测试文件 **59 passed**，一个既有 AnyIO 弃用警告。覆盖真实受限子进程上传及重启后的报告读取；没有运行恶意样本。前端 `typecheck` 和生产 `build` 通过。首次构建因现有 Next.js 16.4.0 的已知漏洞提醒退出，再次构建完成但仍有告警；本次未升级依赖。这些结果只适用于当前源码，不替代完整回归、浏览器交互验收或真实日志评测。

## 原始实现与历史说明

## 运行

安装既有 Python 3.12 环境及新增固定依赖 `PyYAML==6.0.3`（MIT），重新构建前端：

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-win-py312.txt
$env:NEXT_TELEMETRY_DISABLED='1'
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m experiments.serve_local
```

访问 `http://127.0.0.1:3417/behavior/`，使用现有仓库外本地访问密钥建立会话。示例文件为 `backend/tests/fixtures/sysmon_harmless.json`：**纯合成描述，命令从未执行**。导入后应显示 6 事件、2 进程、1 条 Certutil 规则信号。真实报告与示例文件明确区分，没有自动演示回退。

仅监听回环、同源 API，继承 HttpOnly / SameSite 会话及无缓存响应。不要公开无额外边界的服务。用户真实日志可能含命令行、用户/主机名和路径；按私有材料管理，不提交 Git。此功能不运行日志中的命令，不动态执行 PE。

## 输入契约

字段/事件语义依据 [Microsoft Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)，规则字符串和条件依据 [Sigma 规范](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)；本实现只支持下述明确子集。

首版支持 UTF-8 Sysmon `<Event>` / `<Events>` XML（含默认命名空间）及规范化 JSON：

```json
{"events":[{"event_id":1,"provider":"Microsoft-Windows-Sysmon","computer":"synthetic.example.invalid","timestamp":"2026-10-19T00:00:01Z","record_id":"1","fields":{"ProcessGuid":"{fixture}","ProcessId":"40","Image":"C:\\Lab\\inert.exe","CommandLine":"synthetic only, never executed"}}]}
```

JSON 字段名区分大小写，事件字段值为字符串。时间必须带时区；转换 UTC 后保留原时间。XML 读取 System 的来源/主机/事件号/RecordID/TimeCreated 及 EventData 具名字段。拒绝 DTD、实体声明、重复 JSON/Data 字段和非 UTF-8。原始文件 SHA-256、输入序号、RecordID、字段原值与缺失项均可追溯。

**EVTX、任意 JSONL、其他 EDR 导出格式不直接支持**，必须先在可信工具导出 XML 或转换为此契约；禁止调用日志中的转换命令。公开 OTRF 回放脚本展示一种固定、可审计的 JSONL 转换，而非通用隐式兼容。

语义覆盖：1 创建、3 网络、5 终止、6/7 驱动与映像、8 远程线程、9 原始磁盘读取、10 进程访问、17/18 管道、25 进程篡改、11/23/26 文件、12/13/14 注册表、22 DNS、24 剪贴板变化、255 传感器错误。其他事件保留字段并列为 unsupported；255 使报告 incomplete。未观察事件不等于该传感器功能已启用、完整或无行为。

## Sigma 语义与来源

两条规则完整保留 SigmaHQ 原始 YAML、作者、链接及 DRL 1.1 许可：

- Suspicious Download Via Certutil.EXE（medium，upstream test）。
- Group Membership Reconnaissance Via Whoami.EXE（medium，upstream test）。

固定 upstream `b7920ed31356fb7f6a9275b34737d8604c65bac3`，清单 `rules/sigma/manifest.json`，资产集 `sigma-offline-v1`。每次受限解析校验原文件 SHA，使用 `yaml.safe_load`；不接受任意规则上传。命中报告保留作者（DRL 要求）、规则 ID、来源、版本、资产 SHA、级别和事件 ID。发现测试状态规则不等于生产准确率已验证。

当前支持 Windows process_creation 映射 Event 1、registry_set 映射 Event 13、file_event 映射 Event 11；字段 map 的 AND、list-of-maps 的 OR、字符串值/列表、默认不区分大小写的 Sigma `*` / `?` 与转义、`contains` / `startswith` / `endswith` / `all`；条件为 selector、括号、and/or/not、all/1 of glob/them。字符串匹配不做分词、编码转换或命令执行。

**不支持** regex/re、windash、base64、cidr、fieldref、数值比较、聚合/时间窗、多事件 correlation、其他 logsource、null/非字符串检测值。逐条完整检查，非命中分支中的不支持项也标 unsupported。缺字段使用三值逻辑，`not missing` 不会变成命中。unsupported / field_incompatible / not_observed / unavailable 与 no_match 分开呈现。

## 跨事件与融合回放（sysmon-offline-v4）

这是应用内置的五种关联，独立于单条 Sigma 匹配。报告的 `chains` 列出进程创建与关联事件 ID。
同主机、同来源进程 GUID、映像一致且生命周期有效才可关联。每个进程每种信号只展示首组。
前两种需要两项操作相距不超过 60 秒，可同毫秒，不能据此推断执行顺序。

| 信号 | 事件与约束 |
| --- | --- |
| 内存写权限与远程线程 | 10、8 的目标 GUID 和映像均相同，目标不能是来源自身 |
| 敏感进程读取权限与转储 | 10 对 LSASS 有读取权限，11 创建 .dmp。不能确认文件内容 |
| Mavinject 远程线程 | 1 的命令行包含 DLL 和注入参数，8 的目标 PID 与命令参数一致，目标 GUID 与来源不同，间隔不超过 60 秒 |
| 登录脚本写入 | 1 创建 reg.exe 后 60 秒内，13 写入对应登录脚本值，要求命令与脚本路径相符 |
| 临时脚本与成组文件写入 | 同一进程在 60 秒内写入临时 JS/JSE/VBS/VBE、同目录的 EXE 和批处理文件。直接子进程为 WScript 或 CScript，首个脚本参数与写入的完整路径一致 |

最后一项识别脚本宿主的 //B、//NoLogo、//I、//U 开关。若日志声明的父映像与已关联父进程冲突，则不生成该信号。合法安装器也可能触发最后一项。父进程只关联这组明确的事件，不继承子进程的其他告警。

网页关联成功后在 `static_link.fusion` 显示原判、静态告警引擎、同进程规则 ID 和行为链类型。
重复或冲突的 SHA256 字段不建立关联。其他进程、子进程、仅 PID 关联和样本身份规则不作为同文件行为证据。
`both`、`behavior_only`、`static_only`、`identity_only`、`conflict` 区分两侧信号和冲突。
日志不完整时仍需核对全局状态，不能把缺少一侧的信号解释成阴性。历史报告不会重新计算。

默认档回放固定 OTRF 版本的 14 份日志，共 3,026 条 Sysmon 事件。按下文命令更换
`--log` 和输出目录即可复现。TimeCreated 缺失或无时区时，转换器取 Sysmon UtcTime，
记录 `utc_fallbacks`。通用上传器仍要求带时区。四个未通过单成员或体积检查的包未纳入。

| 输入 | b6c09e3 信号 | 本版信号 |
| --- | --- | --- |
| bitsadmin | 1 | 1 条 Sigma |
| comsvcs、dumpert | 0 | 各 1 条转储关联 |
| mavinject、logon | 0 | 各 1 条远程线程或登录脚本关联 |
| registry、image1、image2、service、listener、prompt、sharpview、vault | 0 | 0 |
| copy | 0 | 0，6 条事件缺少 ProcessId，结果不完整 |

同一批规范化输入预加载规则，预热一次、交替七轮，分析函数处理整批中位数 163.25 → 117.73 ms。
缓存只存规则模式转换结果。新版单份受限进程回放 P50 218.5 ms，P95 266 ms（最近秩），
14 份总计约 3.06 s，含启动与写出明细，不含网络下载。无解析失败，进程均已回收。
公开实验日志是开发证据，含不同场景，缺少独立真值和正常基线。不能将 5/14 当作检出率。
静态融合通过合成日志与 API 测试验证，没有与这些日志配对的真实二进制。

## Windows EVTX 与课程日志复测

在 Windows 本地使用系统事件读取器，仅读取 Sysmon。请使用新输出文件，将 XML 导入行为证据页面。
不向 Web 接口直接上传 EVTX。进程 GUID 请取自对应主机进程创建事件的 ProcessGuid 字段。

```powershell
.\vm\Export-SysmonLog.ps1 -Path .\sysmon.evtx -Output .\sysmon.xml
.\vm\Export-SysmonLog.ps1 -Path .\sysmon.evtx -ProcessGuid $guid -Output .\process.xml
```

可选进程筛选保留本进程、来源进程以及直接子进程创建记录。按日志顺序默认最多 400 条，
可用 `-Limit` 调至 1,000 条，XML 上限 4 MiB。留意导出器返回的 Truncated，截断时只代表前缀。
导入仍有 768 KiB 规范化证据限制，超限时缩小窗口。输出包含隐私信息，请仅保存在受保护的本地目录。

Lab5 的 13 份有效捕获按已核实 SHA-256 对应的 GUID 导出 987 条事件，其中一份达到 400 条并截断。
用 course 档和五份历史静态报告在本地 API 测试客户端回放，复核 SQLite 读回。
旧逻辑漏排 `hash` 类身份规则，13 份单事件记录都会重复计为行为信号。
修复后，单独创建记录均只保留静态告警。加入上下文后，样本 1 至 5 分别有 2/2、1/5、
2/2、2/2、2/2 份同时有静态与行为证据。样本 2 另四份只观察到创建事件。
这批材料用于开发，不应作为独立准确率。三份对照导出两份内容相同，
去重后共 667 条事件，无规则或关联告警。其中 400 条的窗口截断且状态不完整，无法据此估算低误报率。
旧报告不会自动重算，需要重新导入。公开 14 份回放仍有 5 份出现信号。

## 进程与静态关联

按主机（大小写不敏感）、ProcessGuid、有效时间建立创建节点。GUID 不跨主机；重复创建产生歧义时不强行合并。终止按时间排序，取最早唯一有效终点，不被重复终止延长；父节点必须覆盖子创建时间。没有 GUID 时，只允许唯一、显式起止且无重叠的 PID 生命周期回退。名称不用于身份，无法关联的事件保留 `process_id:null`。相同时间但无法证明先后顺序的父边保守不建。

从静态详情选择“导入日志并尝试精确关联”。只有 ProcessCreate `Hashes` 的完整 SHA256 与已存在静态报告相同才建立 `log_claimed_sha256`，并列出对应进程节点。**这是导入日志的声明，不是日志真实性验证或该 PE 被实际执行的证明**。缺哈希/原报告缺失/同名文件均不自动关联。静态五引擎、模型分数及融合保持原样，行为信号不加入阈值。

## API / 持久化 / 边界

- `POST /v1/behavior`：原始 XML/规范化 JSON 字节，201 完成报告；可选 `?task=<id>&file=0`。
- `GET /v1/behavior?limit=50&offset=0`：报告摘要；可用 `sha256` 过滤已明确关联的静态报告。
- `GET /v1/behavior/{id}`：完整报告/JSON 导出；受现有认证保护。
- 错误：413 大小超限、422 格式/规范证据超限、408 上传超时、429 背压、504 子进程 deadline、503 进程/库不可用、507 存储保留阈值。失败没有阴性报告。

导入是最多 20 秒的同步受限请求，**不是可恢复扫描任务**；同一实例仅 1 个行为解析，上传限 10 秒/4 MiB，事件上限 1,000，规范化证据上限 768 KiB，字段数≤64、字段长度≤4,096。独立子进程 256 MiB、既有 Windows Job/Linux supervisor 终止语义，输出≤2 MiB；超时按进程终止，不把 Future.cancel 当强制取消。已有静态队列/Worker 未替换。原始上传只在内存/解析进程传递，不另存原日志。

进程和资源限制不等于文件系统/网络权限沙箱。客户机与宿主机的既有安全边界继续适用；本轮只在宿主导入合成/公开授权日志，未声称新行为 Worker 已在 Linux 客户机单独实测，也未扩大其权限。

`AEGISAV_TASK_DB` 同目录的 `*.behavior.sqlite3` 独立库，schema 1：`behavior_reports(id,created_at,status,source_sha256,linked_sha256,report_json)`；created/id 与 linked_sha256 索引。BEGIN IMMEDIATE 初次迁移、单报告事务、WAL、synchronous FULL、busy_timeout 5s、启动 quick_check。损坏或未来 schema 启动失败，保留文件。Unix 新目录0700、DB0600；Windows 继承现有私有目录 ACL，部署方仍需检查账户访问范围。

规范化字段（包括命令行）保存在报告库，不能声称完全不含敏感日志。128 MiB 主库或磁盘余量不足512 MiB停止接收，内存模式最多32报告；不自动删除正式报告。阈值是保留余量，不是含 WAL 的精确硬磁盘配额。服务中断时未完成导入没有“已完成”报告，重启须重新导入；完成报告仍可读取。重试可能生成新报告 ID，不承诺提交幂等。

## 复现与验证

```powershell
$env:PYTHONPATH = 'backend'
.\.venv\Scripts\python.exe -m pytest backend/tests -k behavior -q
.\.venv\Scripts\python.exe -m experiments.behavior_public_replay artifacts/my-public-replay
.\.venv\Scripts\python.exe -m experiments.behavior_public_replay artifacts/my-bits-replay --log bitsadmin
```

公开日志：OTRF Security-Datasets，MIT，固定 `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` 的 IE 注册表查询回放；只读取 ZIP 中唯一受限 JSON 成员到内存，不解压文件到磁盘。结果保存在忽略的 artifacts；不提交原日志、主机标识或私有报告。保留来源、压缩包/成员/转换后 SHA；排除非 Sysmon 事件数显式报告。此测试既不是执行样本，也不是恶意真值评测。

历史行为验收聚合见 [行为证据摘要](https://github.com/Skylar-Jiang/AgeisAV/blob/8f24f92d16d40e538e82b5cfdf7f39d40220f50a/docs/benchmarks/stage_f_summary_20261019.json)，可复现课程回放见 [课程指南](COURSE_GUIDE.md#sigma-lab)。EVTX 原生解析、完整 Sigma correlation、日志签名/防篡改采集及任何 Windows 动态执行沙箱均未实现；后者需另行明确授权、安全与资源方案。
