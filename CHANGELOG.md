## 2026-12-02 兼容远端49fb037

当前开发基线已更新到49fb037，保留先前全部课程与质量增量。解决行为引擎/页面/类型3处冲突，保留缓存、档位、来源类型及新增v2覆盖字段。Sigma三档14/29/41；后端590通过2跳过，审查66通过；Next16.4.6类型检查及构建通过。尚未提交/推送或合并主线。详见 `quality/next_stage/COMPATIBILITY_20261202.md`。

## 2026-12-01 本机准入复核补充

新增审查包已按增量合入独立分支。源码绑定修复及验证见 `quality/next_stage/LOCAL_REVIEW.md`。当前候选 YARA **973**（历史974误计一条注释声明）、Sigma40；新增启用0。Windows专项66通过，后端受影响回归191通过。原界面、引擎、规则源码、依赖与默认启用档不变；历史545/2不是本轮重跑。

# 课程增量候选
- 基线 ea66a72，完整保留主线深色导航、静态 scanner、任务机制与私有研究目录排除策略。
- 静态 YARA 分为公开 246、课程 10、报告候选 10；声明和元数据集合测试通过，编译未验证。
- Sigma 配置分为公开 2、课程增量 15、报告候选增量 8；支持按事件类型匹配与严格 SHA256 token；任意 regex 不开放。
- 增加课程覆盖 API、资产页来源过滤、行为配置选择、加载态修复与大文件候选预算；未构建前端。
- 增加本地评测程序及验收/覆盖/准入记录；保留原始功能测试与解析开销对照。
- Next.js 16.4.6 更新失败，原锁文件未被手工篡改；真实数据、完整构建、发布审查及性能验收未完成。

## 2026-11-30 Windows 本地复核补丁
- 原样候选已通过完整 518 项 / 跳过 2 项；本地补丁后相同。三档 YARA 246/256/266 编译通过。
- Next.js 升至 16.4.6 并由 npm 生成锁文件，重新 npm ci 后类型检查/生产构建通过，官方生产依赖审计已知漏洞总数 0。
- 修复资产页直接登录后课程覆盖不刷新、课程来源被误标为 SigmaHQ 链接、仪表盘洞察加载时错误宣称五引擎就绪，以及新测试在 Windows 非 UTF-8 默认编码下读文件的问题。
- 真实 Worker API 已验证三档行为规则、大文件无害夹具与无效输入；ClamAV/ML 缺配置时仍如实弃权。
- 历史未编译/未构建描述记录原交付环境；本轮新证据见 HOST_VALIDATION.json 与 quality/evidence/windows_review。全部课程验收仍为 false。

## 2026-12-01 检测质量增量
- 合入证据审核模块，修复实际ML字符串证据兼容、清单/结果字节绑定、来源与去重口径，新增认证导入、私有存储、独立指标、错误及基线对照、JSON/CSV导出。
- 新增4条截图支持的精确身份Sigma和事件7解析，报告候选档29条；未编造Lab03磁盘特征或hrtg普通API组合，保留缺口。
- 新建隔离公开候选974 YARA/40 Sigma（不计private/global辅助规则），固定来源/许可/摘要并保留失败和慢规则，不默认启用。
- ClamAV1.5.5官方签名与库更新通过，私有回环受控运行，4/5引擎就绪；ML缺冻结资产时如实不可用，运行时健康探针已完善。
- 默认关闭的内容版本绑定规则缓存已做冻结输入加载对照；10个微软签名良性文件前后结果无变化，不作为泛化检测证明。
- 深色统计页展示真实评测/弃权/对照/导出与加载性能，覆盖与资产页展示真实库存。工程回归545通过2跳过；真实课程/VirusShare/真实日志仍未新扫，最终验收false。


## 2026-12-01 offline admission review
New declaration-level quarantine audit and course coverage audit; 25 new tests + 15 existing evidence-audit tests passed. No scanner/rules/GUI changes, new sample scans or activation. See quality/next_stage/ADMISSION_REVIEW.md and quality/evidence/admission_review/. Historical Windows full regression retained, not rerun here.
