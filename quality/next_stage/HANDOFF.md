# 下一轮源码与证据交接

本轮从已复核的607文件源码继续，保留ea66a72主线和codex/review-latest-course-20261130独立工作树。未合并、未推送。完整源码根的DELIVERY_MANIFEST.json用于字节完整性；不是公开发布门禁批准。

## 当前结果
后端完整回归545通过2跳过；增量原始15项单测已本机验证。YARA246/256/266资产未改；Sigma2/17/29，新增4条仅为报告截图精确身份，非泛化特征。前端Next16.4.6、类型与构建通过；未更改锁文件，因此沿用上一轮官方生产审计0已知漏洞而不冒充新审计。

ClamAV1.5.5/库28197已用官方签名验证和FreshClam获取，本机当前4/5引擎可用。组件是私有回环临时sidecar，不是系统服务；控制器最大生命周期3600秒，Windows Job 2.5GiB及CPU预算。退出后接口如实不可用。ML缺原冻结资产，未另训模型。

10个Microsoft有效签名Windows工具完成同一冻结输入前后只读扫描，产品FP=0/10、无状态变化。范围窄且非独立代表性数据；Recall/FNR为null，零误报上界不支持总体低误报承诺。CSV/JSON与私有存储已测，原始协议/逐文件记录在evidence/next_stage/benign_pilot。两轮来源启用声明不同造成的来源层弃权变化是仪表记录改进，不是检测提升。

974 YARA和40 Sigma公开候选保留原文、许可、固定提交和摘要；YARA不计private/global辅助声明。Sigma五类事件各8条。仅做编译/兼容与有限无害筛查，失败和超时保留，全部未默认启用。加载缓存仅进程内复用，默认AEGISAV_RULE_CACHE=0，局部热加载收益不等于一次性Worker提速。

## 接口与复现
标准实现是backend/aegisav/evidence_audit.py；quality/next_stage/evidence_audit.py保留独立入口。cohort_eval完成后自动生成audit.json，旧summary键保留。协议增加enabled_yara_origins，缺失时不推断来源阴性。导出包保留manifest_json、protocol_json及records_jsonl原始文本，API只接收记录，不读任意宿主路径，不接收PE。

```powershell
$env:PYTHONPATH='backend;.'
python -B -m unittest discover -s quality/next_stage -p test_evidence_audit.py -v
python -B -m pytest -q
python -B -m aegisav.evidence_audit --manifest quality/evidence/next_stage/benign_pilot/manifest.json --run quality/evidence/next_stage/benign_pilot/candidate --compare-to quality/evidence/next_stage/benign_pilot/baseline --output <NEW_PRIVATE_PATH>/audit.json --export-bundle <NEW_PRIVATE_PATH>/bundle.json
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

## 给GPT的继续开发指令
```text
先验证本包DELIVERY_MANIFEST、VERIFICATION.txt、HOST_VALIDATION、ACCEPTANCE_MATRIX和MISSING_INPUTS，再检查实际Git HEAD/status。仅在当前增量源码上修改，保留深色布局、Next16.4.6、认证/Worker/预算/弃权语义和既有通过的测试；不要用旧包覆盖，也不要把隔离公开候选直接并入稳定库。
用户本轮要求暂不连接虚拟机，宿主仅用良性/无害夹具。后续真实检测须先取得用户明确的新输入或恢复指令。补充真实课程清单，核对lab8截图；不要把18个或全书未经确认当全部。优先补Lab03-03/04原始磁盘证据、hrtg高辨识度特征、Lab07-02和Lab07-03.dll行为。4条新Sigma是历史截图身份，不能代替真实日志或原件验证。
在已有冻结ML资产到位后验依赖、特征适配器摘要、2568维和两模型，不改结构/阈值。公开候选逐条补依赖/格式/许可/正反例/慢规则与独立确认，失败不删，收益未证实不默认启用。保留1000唯一VirusShare和1000多样良性目标，但只计实际唯一完成扫描的文件，不用哈希清单/复制/合成补数。
从已有原始逐文件结果复用audit和GUI，不把运行统计当准确率，不把来源声明修复或缓存命中当能力提升。按五级验收维护矩阵，补四人实际分工和真实报告。只重跑受影响实验。保持独立分支、不合并、不推送；返回完整源码、真实命令日志、Git可应用差异和可验证回滚。
```
