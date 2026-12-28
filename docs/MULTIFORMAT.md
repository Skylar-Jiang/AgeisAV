# 多格式 YARA 与脚本静态分析

HTML 表单复核支持字符引用表示的邮箱分隔符，忽略模板、标题和文本框内的示例标签。
独立 JS 和内嵌脚本的复核同时统计 `\xNN` 与 `\uNNNN`，排除转义后的字面反斜杠。
这些信号不改变融合判定。与 63aee6d 配对比较，按内容去重的 298 份 Git 文档和
4,591 份本地依赖 JS（各不超过 512 KiB）均未触发上述提示。四轮交替运行的复核阶段
中位耗时分别从 25.23 到 24.87 ms、从 2,487 到 2,518 ms。新增覆盖仅用无害构造输入验证，
不能据此估算真实检出率或误报率。

带 BOM 的 UTF-16 网页在 512 KiB 内可生成复核提示，查哈希及引擎仍用原字节。
禁用的输入控件不作为预填凭据表单证据。Excel 二进制工作簿按目录标识区分有无 VBA 项目，
不据此判断恶意。在 1,400 份本地依赖 JS 上，HTML 预筛复核阶段中位数从 17.51 降到 2.22 ms，
297 份 Git 文档 HTML 从 22.51 增至 22.99 ms。均为五轮中位数，不能代表整机扫描提速。
另加 4 份 HTML，全部 1,701 份均无表单复核提示。旧版 JS EncodedEval 规则曾命中一份依赖。
以 eval 为中心限制其他标记在 8 KiB 内可去掉该命中，但同样丢失间隔较大的合成阳性，未采用。


初版基于 `348bf0d`。原有三个规则档保持不变。`multiformat` 从报告候选档扩展而来。新规则在扫描器中命中时按既有策略给出需复核信号。识别格式、解析脚本和显示行号本身不改变判定。

## 单层附件与复核范围

多格式档还会对 GZIP、Bzip2、XZ 单流解压后做一次 YARA-X 检查。输入上限 8 MiB，
解压上限 1 MiB，XZ 解码器内存上限 32 MiB。只接受完整单流，不递归。
解压后若识别为 ustar，会先校验头部与结束块，再逐文件扫描，防止拼接不同文件的特征。
至多处理 64 个目录或普通文件头和 8 个非空文件。报告只显示 `gzip_tar#2` 等序号。
已识别的流遇到截断、拼接、超限或不支持的 tar 结构时，YARA-X 返回
`error / compressed_stream_incomplete`。其余引擎的结果单独保留。

多格式档对不超过 8 MiB 的普通 ZIP 和 MIME multipart 邮件复用 YARA-X 扫描器。
ZIP 只接受经典目录、至多 64 项，检查前 8 项中的未加密存储或 Deflate 成员。
邮件检查前 8 个直接部件中的 Base64 内容，要求合法边界和编码。每个解码结果最多 1 MiB。
只在内存中读取，不递归，不返回原始成员名。报告中的 `zip#1`、`mime#1` 按容器顺序编号，
命中偏移相对解码后的内容。嵌套扫描仅接受自编静态特征，APK 清单与 DEX 仍走专用路径。
超限、加密或不支持的内容可能没有被检查，外层无命中不能证明内层安全。
RAR4 仅读取最多 64 个成员头，核对 CRC 后若同时发现可执行文件和互联网快捷方式，提供复核提示。
这条提示不参与融合，也没有解压 RAR 成员。

PDF 的长域名和文献链接组合由 YARA 初筛，扫描器再核对注释矩形、链接域名与目标布局。
文献链接规则 1.1 对较短查询、百分号编码或较矮的横幅要求至少 20 个链接，
且后续 PDF 引用至少来自 12 个主机，同时包含 HTTP 和 HTTPS。资料索引仍有误报可能。
仅命中裸 YARA 文本不能替代应用层检查。网页新增编码登录页和隐藏框架脚本加载规则。
Android 新增后台短信、悬浮窗与系统设置权限组合规则，相关权限也可能出现在正常辅助工具中。

## 开启与回退

多格式档新增 51 条项目规则。独立审核共 399 条，应用还会载入 5 条仅作分析提示的 PE 规则。
以下规则仅给出可疑提示，见[配对复测](EVALUATION.md)。

- `Aegis_HTML_ArithmeticEval` 和 `Aegis_HTML_ArrayCoercion` 检查密集拼接与解码、动态求值或脚本加载的组合。混淆教学页面也可能命中。
- `Aegis_PDF_DecoyBibliography` 对短查询参数额外要求独立的 HTTPS 大幅点击区、位置在全部引用之上，以及密集的跨站混合协议 PDF 引用。

- `Aegis_Office_XLMAutoOpen` 检查 OLE 文件中工作簿、Excel 4.0 宏表和自动打开名称记录的组合。
  仅检查字节特征和顺序，未还原整个工作簿。合法的旧宏自动化文档也可能命中。
- `Aegis_DEX_TelephonyLoader` 检查主 DEX 中短信、设备标识、动态加载和网页接口的组合。
  `Aegis_DEX_SMSBroadcastLoader` 检查短信广播中止、开机、动态加载、设备与账户读取、
  进程创建和网络接口共现。两者都仅反映静态标记，旧版短信管理工具可能误报。
  APK 必须先在二进制清单中同时出现安装请求、手机状态、下载完成和包新增标记，才额外读取
  根目录唯一的 `classes.dex`（最大 8 MiB）。重复或超限记为引擎错误。证据标为 `apk_dex`，
  偏移相对于该成员。独立 DEX 可直接匹配。没有遍历次级 DEX 或执行任何代码。
- `Aegis_HTML_RepeatedDecoder` 要求同一页面重复出现编码表、字符还原、动态求值和脚本标记。
  `Aegis_JavaScript_HexRequestTail` 关注末尾 4 KiB 的密集数值转换与请求，
  `Aegis_JavaScript_CookieExecutableRedirect` 关注末尾 2 KiB 的 Cookie、请求、跳转与可执行文件标记。
  三者都只检查静态共现，正常下载页、前端库和受保护的应用也可能命中。
- `Aegis_APK_SMSOverlayControl` 要求二进制清单共同出现短信、通讯录、悬浮窗、锁屏、
  开机、后台进程、电话状态及安装通知标记。标记不等于权限已获批，企业设备代理也可能满足条件。
- `Aegis_HTML_PasswordBotSubmit` 检查密码输入框、脚本、表单收集与拦截标记，并要求机器人 API 地址
  与消息提交路径相距不超过 512 字节。仅验证过合成案例，未证明存在凭据外传。
- `Aegis_JavaScript_EncodedEval` 兼容调用括号前的空白。只出现字面量 CommonJS 模块查询时不触发，
  同时存在其他动态求值标记时仍检查编码组合。规则只做静态匹配，不执行脚本。
- `Aegis_APK_ProtectedTelephony` 检查清单中的壳入口、开机启动、短信发送、通讯录、
  录音、系统日志与设置写入标记。另须同时包含通话记录、去电处理和解锁标记，或同时包含
  短信读取、接收和悬浮窗标记。加固过的旧版通信软件也可能满足条件，须人工复核。
- `Aegis_HTML_VBScriptHexDrop` 在不超过 2 MiB 的输入中检查 VBScript 标签至启动调用之间
  是否同时出现十六进制 MZ 数据、文件系统对象、Shell 对象、可执行文件扩展名及创建和写入标记。
  遇到脚本结束标签即停止关联，不还原或执行内容。完整展示脚本的培训页面也可能触发。
- `Aegis_HTML_UnindexedCredentialPost` 由 YARA 初筛，再核对 robots 声明、预填邮箱与密码是否在同一有效外部 POST 表单。
- `Aegis_JavaScript_WrittenPasswordSubmit` 检查表单写入、字段读取、自动提交及邻近的远程地址和请求标记。合法门户也可能使用这些结构。
- `Aegis_PDF_HiddenDuplicateLink` 检查首个链接的矩形坐标是否重合、相邻两个目标是否相同，
  并要求特定路径结构以及后续 PDF 链接或带边框的图像链接组合。只覆盖明文、特定排版的 PDF，自动生成的目录可能误报。
- `Aegis_APK_AdminAccessibilitySMS` 检查二进制 Android 清单中的设备管理、无障碍、
  悬浮窗、安装和短信能力标记。根目录同时有 `AndroidManifest.xml` 和
  `classes.dex` 或 `resources.arsc` 之一时进入 APK 清单扫描，覆盖不含 DEX 的资源包。
  目录结构本身不触发告警。普通多格式扫描仅对识别出的 APK 在内存中读取根清单，
  只接受单个未加密、存储或 Deflate 格式的清单，压缩前最多 1 MiB，压缩后最多 2 MiB。
  重复、超限和 CRC 错误记为 YARA 错误。命中位置相对于清单，证据标注 `apk_manifest`。
  这些字符串不能证明权限已授予或行为已经发生。企业管理软件也可能包含它们。
  如需复查其他内部文件，参见[独立 APK 扫描实验](APK_STATIC_SCAN.md)。
- `Aegis_JavaScript_ObfuscatedRedirect` 检查小型脚本中的密集转义、重复短函数、Cookie 访问、
  字符转换和跳转。混淆过的正常登录脚本也可能命中。
- `Aegis_MIME_AttachedCredentialPost` 检查多部分邮件的 HTML 附件标记、密码框、取值及
  向外部 URL 提交的 AJAX 片段。仅检查字节模式，支持部分 quoted-printable 写法。
  不解析完整 MIME 树，不证明密码确实外传，不访问目标地址。

`Aegis_HTML_TinyExternalFrame` 要求同一个 iframe 的宽高均为
0 或 1 像素，地址使用明文 HTTP，且页面同时包含 ActiveX、解码和求值标记。命中仅提示可疑，
不能证明脚本被执行或页面已经失陷。旧版浏览器兼容库和跟踪框架可能共同触发。
普通 HTML 结构可单独显示格式提示，不会自动告警。见[开发样本复测](EVALUATION.md)。

在仓库根目录的 PowerShell 设置以下两个变量，再从同一窗口按 [源码启动说明](../README.md) 启动服务。第一个变量选择静态规则，第二个允许工作台接收非 PE、非 PDF 文件。Sigma 日志仍使用原有三个档位。

```powershell
$env:AEGISAV_RULE_PROFILE = 'multiformat'
$env:AEGISAV_INCLUDE_OTHER = '1'
```

当前合并版本的多格式档共 373 条 YARA。下文原配置计数保留当时的实验口径。服务启动自动编译当前档。若先前绑定过预编译包，必须使用新配置对应的编译包及其可信摘要，旧包与新规则源不匹配时加载器会拒绝。回退时将两个变量分别恢复为此前值（默认 `public` 和 `0`），重启服务。历史报告不会重新计算。

RTF 内嵌 Package 规则 1.1.0 保留原明文条件，并检查对象数据开头至多 256 个字节之后的连续十六进制脚本宿主名。仅用于提示复核，不解析或运行对象。相对 `4bb9ca5`，以六种前缀长度和两种十六进制大小写组合的无害标记由 0/12 增至 12/12，16 个去重反例均未命中。真实 RTF 检出和误报仍待验证。

## 第一阶段 · 原规则审查

对四档源码逐一编译，逐条对照元数据、ID、声明、来源、类别及规则文件。检查同名 ID、完全相同的文件和完全相同的 strings/condition 部分，未做逻辑等价证明。逐条清单见[审查数据](benchmarks/multiformat_20261217.json)的 `active_audit.rules`，其中 `file_witness_hit` 只说明整份规则文件中提取的字符串能否触发该规则。字节模式、文件属性和精确哈希等条件需要专门证据，未触发不代表无效。

| 原配置 | 累计条数 | 增量 |
| --- | ---: | --- |
| public | 246 | 246 条 ReversingLabs 规则 |
| course | 279 | 教材特征 28 条、样本身份 5 条 |
| report_candidates | 289 | 特征候选 10 条 |

## HTML 表单规则复测

相较 `86a74be`，`Aegis_HTML_CredentialPost` 1.1.0 要求 HTTPS 提交地址和 POST 方法关联同一表单起始标签，
密码属性出现在输入标签中。支持单双引号及有限空白，保留解码和跳转标记要求。仍是静态复核信号，
无法判定站点归属或证明密码实际发送，也不保证输入框属于目标表单。

用多格式档 372 条规则、哈希和模糊哈希复测，ClamAV 未配置，PE 模型不适用。按引号、空白、
属性顺序、UTF-8 与 UTF-16 组合的无害正例从 4/16 告警增至 16/16。拆分表单、data 属性及缺失标记等
去重反例从 14/72 降至 0/72。Git 安装文档 250 份和前端依赖网页 6 份去重后两版均无告警。
上述数据用于开发，不代表独立检出率或误报率。运行 `python -m pytest backend/tests/test_multiformat.py -k credential_post` 复核组合。

## 第二阶段 · 公开候选筛选

[上游清单](../quality/public_candidates/INVENTORY.json)记录历史 974 条中有 1 条已注释。核验 238 份 YARA 源文件的来源、摘要和声明。辅助规则不计入 973 条。原目录未改动。按文件禁用 include 独立编译，使用无执行内容的字符串夹具以及下述对照进行筛查。逐文件状态、原因、命中和耗时见数据的 `candidates`。每份文件可通过路径和 SHA-256 回查来源与授权说明。

| 结论 | 数量 | 处理方式 |
| --- | ---: | --- |
| 合成命中且本轮对照未命中 | 322 | 仅作复核名单 |
| 缺少合成正例 | 625 | 需要独立验证 |
| 文件编译失败 | 25 | 涉及 9 份源文件，6 份缺少依赖标识符，2 份正则不兼容，1 份类型错误 |
| 命中对照 | 1 | `with_sqlite` 在 6 个对照上触发，暂排除 |

其中 91 份文件的全部 161 条检测声明通过本轮初筛，可用 `whole_file_for_review` 查找。其余入围规则与未通过的规则共处同一文件。不能按整文件直接加载。没有将这些规则加入运行配置。第三方规则仍待来源和授权逐项核对、代表性对照、真实阳性及额外收益验证。

## 第三阶段 · 新增自编规则

| 文件 | 类别 | 关注点 |
| --- | --- | --- |
| [脚本规则](../rules/yara/multiformat/scripts.yar) | PowerShell 3、JavaScript 3、VBScript 3、批处理 2、Python 3、Shell 1 | 多个静态标记共同出现，例如解码与动态调用、外部流与文件写入 |
| [文档规则](../rules/yara/multiformat/documents.yar) | HTML 3、PDF 3、Office 2、RTF 1 | 表单和跳转、嵌入对象、宏相关标记与外部模板 |

[规则元数据](../rules/yara/multiformat/metadata.json)列出每条规则的来源、版本、范围和潜在误报场景。合法部署脚本、前端打包程序、交互式表单也可能匹配。脚本和 HTML 的新规则限 512 KiB，其他文档限 16 MiB。每条新增规则最多返回 32 个匹配位置，截断时带 `matches_truncated`。规则仅看原始字节，不会解压 Office 内部流。脚本编码解析不会转换传给 YARA 的原始内容。

## 第四阶段 · 格式分析

- 脚本分析检查开头至多 16 KiB，按内容识别上述六类脚本。支持 UTF-8、带 BOM 的 UTF-16 和 GBK 回退。Shell 依赖解释器声明。Python 在完整且复杂度受限的文本上解析语法树，统计导入、函数和调用。其他语言使用词法线索，可能命中注释、文档或字符串。
- 报告 `script_analysis` 只包含编码、扫描范围、结构数量及最多 16 处类别和行号。截断有明确标记。文件名不参与判定。解析器不执行脚本，不导入目标中的模块，不返回源代码和参数值。
- 识别常见 RTF 头及 OLE 容器头。Office ZIP 只检查有界的经典目录，若发现对应 VBA 项目文件名显示宏容器提示。目录项不能证明宏有效或已执行。保留原有 PDF、HTML 和 PE 处理路径。

## 第五阶段 · 测试与性能

在本机对 24 条新增规则逐条执行独立的合成标记测试，24 条都能匹配。逐次去掉一个必要标记的 117 个近似反例均未命中。另测了 UTF-16、大小边界、文档头、错误格式、重复标记和受限 Worker 的预编译包。合编测试发现旧写法下的一个 VBScript 标记未返回，改用等价的大小写不敏感正则后复测通过。新增规则的正例使用不连续的无害文本片段，未创建可执行文件。

原有 289 条中，通用的字符串夹具触发了 33 条。此前公开规则和身份规则的大部分条件不能通过该夹具覆盖。本次未证明其余规则的真实阳性能力，亦未补做恶意样本检测。

本机 21 个官方来源文件均通过本地清单 SHA-256 核验。加入 5 个合成对照，4 个配置各测 26 个输入，每项交替顺序重复 4 次。以下为本次开发环境观测，构建及回归任务也在运行。耗时仅计 YARA 扫描器及证据整理，不含引擎编译、进程启动、其他引擎和文件读取。

| 规则档 | 次数 | 对照命中 | P50（ms） | P95（ms） |
| --- | ---: | ---: | ---: | ---: |
| public | 104 | 0 | 62.992 | 88.666 |
| course | 104 | 0 | 64.022 | 93.538 |
| report_candidates | 104 | 0 | 64.548 | 93.583 |
| multiformat | 104 | 0 | 63.853 | 92.995 |

4 档无超时或扫描错误，原报告档与新档在这些输入的原有规则结果一致。4 次重复不是 4 份独立样本。不能由此推断提速、恶意检出率或正式误报率。真实脚本和文档仍需在受控评测中验证。

### 复现

下列命令在项目根目录运行。结果文件须使用新文件名。默认只使用 5 份合成对照。本机若保留与本次一致的 21 份官方软件清单和文件，可在审查命令末尾添加 `--official`。工具只读取清单内的固定对照，不读取恶意样本目录。

```powershell
.\.venv\Scripts\python.exe -B experiments/review_multiformat.py --output review-new.json
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q backend/tests/test_multiformat.py backend/tests/test_script_formats.py backend/tests/test_yara_rules.py backend/tests/test_course_yara_profiles.py backend/tests/test_course_profiles_new.py backend/tests/test_scanner.py backend/tests/test_pdf_campaign_review.py backend/tests/test_scan_process.py backend/tests/test_yara_bundle.py
```

此次 300 项相关回归测试通过。用下列命令从审查结果筛选可整文件复核的候选。

```powershell
$review = Get-Content -Raw -Encoding UTF8 docs/benchmarks/multiformat_20261217.json | ConvertFrom-Json
$review.candidates | Where-Object whole_file_for_review | Select-Object path, p95_ms, by_decision
```
