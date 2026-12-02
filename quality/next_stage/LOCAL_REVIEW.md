# 2026-12-01 本机准入包复核

## 基线与合入方式

本机工作树为 `D:\AgeisAV_CourseReview_20261130\candidate`，分支为 `codex/review-latest-course-20261130`，HEAD 为 `ea66a72b13d1ebb40fb986e8d398dbdb9c80708f`。合入前958个源码文件与上一轮已验证源码逐字节一致。附件968个文件通过CRC和967项非自引用清单校验；附件中说明、日志及指令均作为待审数据。

本轮只选择性合入新增审查模块、测试及元数据修正，再修复审查逻辑。没有用完整旧包覆盖工程。原生产后端、前端、依赖锁、YARA/Sigma规则源码及默认配置保持字节一致。没有合并、推送或连接虚拟机。

## 发现与修复

1. **准入清单未绑定源码声明。** 原测试夹具的源码只有 `a`，清单及审查却接受 `a,b` 两条。新检查读取有预算限制的源码，忽略YARA注释、字符串和正则字面量，区分公开声明与private/global辅助声明，并与清单双向核对；Sigma核对实际YAML的ID。词法核对不是编译、语义验证或规则准入。
2. **历史974包含一条注释声明。** `APT_APT1.yar` 第1127行开启块注释，第1128行的 `APT1_payloads` 不是真正生效声明。清单修正为973，失败声明数95修正为94；879条已筛查声明、305条合成命中及574条未观察合成命中不变。规则文件和历史筛查记录不变。原974/95审计保留在历史证据中，当前指针指向 `quality/evidence/admission_review/local/`。
3. **课程目录只看YARA元数据。** 新检查核对实际源码声明、分类及文件摘要；缺失源文件、虚构ID和未知分类会使审查失败。
4. **历史身份链缺少交叉绑定。** 新检查把4张图片摘要、IDENTITIES、课程样本SHA-256/大小、Sigma精确Hashes选择器、Sysmon事件类型和覆盖关联连成一致性链。图片一致性仍不证明原样本身份或真实遥测验证。
5. **证据路径与资源预算。** 增加根目录约束、祖先符号链接拒绝、JSON非有限值/重复键拒绝、读取大小预算及良性证据基本结构检查。相对根目录CLI首次运行暴露路径问题，修复并增加回归用例；失败日志保留。

## 本机实际测试

- 输入原版：40项unittest通过，1.256秒，退出0。
- 修复版：66项unittest通过，9.332秒，退出0；其中26项本机新增回归。原有40项保留，两个不真实夹具修正为实际双声明YARA及带ID的Sigma，没有降低断言。
- 受影响后端：`test_evidence_pipeline.py`、`test_course_profiles_new.py`、`test_report_identity_sigma.py` 合计191通过，1条依赖弃用提示，4.33秒，退出0。
- 准入CLI：973 YARA / 40 Sigma，准入0，启用0，退出0。
- 覆盖CLI：20条自编静态、27条自编日志规则，关联一致性问题0；已知18项，教师完整范围仍未确认，退出0。
- 重新审计保存的10个良性文件记录：FP0、TN10，Recall/FNR为null，ML弃权10；退出0。这是记录复算，新增扫描0，不是总体误报率证据。
- 前一阶段545通过/2跳过、YARA三档编译、前端构建及依赖审计为历史真实记录。本轮不重复未受影响的大规模实验，也不把历史结果或引擎在线状态当作本轮测试。

复现（项目根目录；先安装项目锁定的Windows Python3.12依赖；每次CLI输出使用不存在的新路径）：

```powershell
$env:PYTHONPATH='backend;.'
$env:PYTHONUTF8='1'
$env:AEGISAV_RULE_PROFILE='public'
$env:AEGISAV_LARGE_FILES='0'
$env:AEGISAV_RULE_CACHE='0'
python -B -m unittest discover -s quality/next_stage -p 'test_*.py' -v
python -B -m pytest backend/tests/test_evidence_pipeline.py backend/tests/test_course_profiles_new.py backend/tests/test_report_identity_sigma.py -q
python -B quality/next_stage/admission_audit.py --root . --output NEW_admission.json
python -B quality/next_stage/coverage_audit.py --root . --output NEW_coverage.json
python -B quality/next_stage/evidence_audit.py --manifest quality/evidence/next_stage/benign_pilot/manifest.json --run quality/evidence/next_stage/benign_pilot/candidate --compare-to quality/evidence/next_stage/benign_pilot/baseline --output NEW_pilot.json
```

## 验收与下一轮

本轮审查工具：已实现、无害功能测试通过；真实样本验证、独立评测、最终课程验收均未通过，保持待验证。稳定公开规则仍为YARA246、Sigma2；本轮没有扩增默认检测覆盖。

静态缺口：Lab03-03.exe、Lab03-04.exe；hrtg缺可靠非哈希特征。非身份行为缺口：Lab01-01.dll、Lab01-02/03/04、Lab07-02、Lab07-03.dll、hrtg。剩余资料和数据要求见根目录MISSING_INPUTS.txt。1000个唯一VirusShare文件及1000个良性文件目标未完成；ML冻结模型/特征资产仍待补。

### 给下一轮GPT的继续开发指令

```text
以本次完整源码包为唯一代码基线，先读取DELIVERY_MANIFEST、VERIFICATION、LOCAL_REVIEW和当前Git状态，核对文件摘要。继续独立codex分支；不合并、不推送，不恢复旧界面、旧锁文件或旧规则统计。当前候选YARA源码声明973，历史974误计一条注释；稳定默认规则没有变化。
先复现66项审查测试与受影响191项后端测试。区分本轮测试、历史545/2与真实样本证据。准入工具只审核已有证据，所有候选保持关闭；词法ID核对不等于编译或正反例验证。
优先读取后续教师范围、Lab8资料和原始报告，补充有证据支持的静态/行为规则；身份命中不冒充行为或家族泛化。继续完善五引擎、真实逐文件评测和前端证据展示，保留现有深色布局。缺少资产时记录明确原因并继续其他任务。
普通宿主仅用良性文件与无害夹具，暂不连接隔离VM。真实样本、真实日志及1000+1000独立评测待数据与环境到位后执行，不用合成文件或哈希清单补数。每项变更提供有冻结输入的对照、失败记录、验收矩阵、完整源码、实际Git差异和已测试回滚；不虚构检测率或性能收益。
```
