# 2026-12-01 公开候选与课程覆盖证据审核

本轮以用户交接包中的 MODIFIED_FILE.zip 为唯一开发输入，保留 ea66a72 主线派生版本。输入清单957项逐项字节和 SHA-256 校验通过。源包无 `.git`；本轮没有访问用户 Windows 工作树，没有合并/推送。原有深色界面、扫描引擎、规则源码、公开默认档、依赖锁和历史测试证据均保持不变。

## 新实现

- `admission_audit.py`：逐条核查隔离候选的源提交、文件摘要、规则ID、已有筛查记录、控制输入身份及缺失证据。区分声明数、规则文件数、成功筛查、合成正例命中和未准入。所有输出均为隔离候选审查，不能改变启用配置。
- `coverage_audit.py`：核对已知课程清单和规则目录、Sigma清单摘要、来源及样本关联；区分精确身份和非身份行为、验证历史截图摘要及良性试点证据路径。范围仅限当前已知18个条目。
- 修正 `DETECTION_COVERAGE.json` 中失效的良性证据路径、4条身份规则的来源字段，以及2条共享特征的关联；补齐准入目录中漏列的4条身份Sigma。共享特征关联不是新增检测证据。

## 实际离线审计结果

历史筛查共278个候选规则文件（238 YARA、40 Sigma）。YARA共974个检测声明；228个文件的879条声明通过文件级筛查，10个文件的95条声明失败；305条声明有合成正例命中，574条成功筛查声明未观察到合成正例。Sigma 40个文件/40条声明中24条找到合成选择器正例、16条未找到。YARA历史筛查仅两种狭窄的已签名良性对照，记录无候选命中；Sigma没有代表性良性日志集。未取得合成正例不等于规则无效，文件级通过不等于每条声明得到功能验证。0条新候选准入或启用。

课程关联核对：20条自编YARA、27条自编Sigma；16/18条目有静态规则，16/18条目有行为或身份日志规则。Lab03-03/04缺静态规则，hrtg仅有静态身份规则。Lab07-02和Lab07-03.dll没有行为规则，Lab01-01.dll、Lab01-02/03/04、hrtg仅有身份型日志规则。4张历史身份截图文件摘要一致，不证明原件身份或真实日志检测。教师完整范围未确认，真实恶意样本及真实行为日志新增扫描均为0。

复算原10个良性文件的已保存记录：产品FP=0/10、Recall/FNR=null。这是证据重算，不是本轮扫描。范围不足以代表总体误报率。

## 复现

从项目根运行（Windows PowerShell）：

```powershell
$env:PYTHONPATH='backend;.'
python -B -m unittest discover -s quality/next_stage -p 'test_*.py' -v
python -B quality/next_stage/admission_audit.py --output NEW_admission_audit.json
python -B quality/next_stage/coverage_audit.py --output NEW_coverage_audit.json
python -B -m aegisav.evidence_audit --manifest quality/evidence/next_stage/benign_pilot/manifest.json --run quality/evidence/next_stage/benign_pilot/candidate --compare-to quality/evidence/next_stage/benign_pilot/baseline --output NEW_benign_reaudit.json
```

输出文件必须不存在；保留旧证据。新增25项专项测试及原15项证据审核测试合计40项通过。本轮环境为Linux/Python3.13；完整Windows后端545通过/2跳过、YARA编译和前端构建来自输入交接包的本地记录，未重新运行。当前环境缺少锁定的YARA-X及PE依赖。未连接虚拟机、未扫描样本、未安装ClamAV或ML资产。本轮不能把4/5引擎本地历史就绪状态当成本环境实时状态。

## 后续

先取得教师Lab范围、Lab8材料、获准的原件或原始日志、冻结ML资产；完整实际评测和逐条准入仍待验证。缺项不通过新增虚构特征来补。所有历史验证和失败记录保留。
