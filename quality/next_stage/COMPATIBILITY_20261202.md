# 2026-12-02 兼容远端更新

## 当前状态

- 新分支：`codex/compat-upstream-20261202`，实际目录 `D:\AgeisAV_Compatibility_20261202\candidate`。
- 新基线：`49fb037e35026583777ae8f654bf28a623e1d886`；远端URL `https://github.com/Skylar-Jiang/AgeisAV.git`。
- 上轮分支及985文件源码原样保留：`D:\AgeisAV_CourseReview_20261130\candidate`；其HEAD仍为ea66a72，工作区修改未提交/推送。
- 原主目录 `D:\AgeisAV` 未切换、未覆盖。新兼容版也未提交、未合并到main、未推送。

## 兼容内容

远端新增一个提交，涉及31文件，含12条项目自编通用Sigma、Sysmon v2覆盖元数据、行为证据页面、合成回归与数据集骨架。通过共同基线ea66a72进行逐文件三方合并，不用旧源码覆盖新主线。

三处冲突已人工整合：

1. `backend/aegisav/behavior.py`：保留本地可选缓存和内容校验、公开/课程/报告档位、精确身份正则受控处理、DNS22及模块加载7路由；同时保留远端项目来源、许可、验证状态、描述、标签、可能误报、适用事件和实际评估数量。v2报告同时输出rule_profile、rule_origin和origin，避免把档位与作者来源混为一谈。
2. `frontend/src/components/behavior-workspace.tsx`：保留深色组件及档位选择，新增覆盖和规则来源详情；支持历史报告缺字段回退，非URL来源不作为外链，验证状态显示实际后端记录，不固定声称所有规则通过验证。
3. `frontend/src/lib/behavior.ts`：合并新增可选元数据与旧版rule_profile，并补齐rule_origin/rule_kind类型。

Sigma三档由2/17/29更新为14/29/41：公开档由2条外部规则和12条远端项目规则组成；课程增加15条、报告再增加12条。课程/报告保持显式选择。YARA三档246/256/266及候选973/40不变。远端12条已启用规则的继承不等于本地隔离候选准入；隔离候选新增启用仍为0。

## 实际验证

- 纯远端基线：行为、API、CLI、规则与源码相关64项通过，19.87秒，退出0。
- 最终兼容版完整后端：590通过、2跳过、1条依赖弃用提示，57.45秒，退出0。
- 证据审查：66项通过，10.303秒，退出0。
- 前端：Next16.4.6；类型检查和生产构建退出0，生成10个静态页面。包文件及依赖锁未回退。
- 新增14项交叉回归覆盖三档来源/唯一性、远端信号保留、DNS/模块加载身份路由、异常logsource及三档真实Worker/API持久化。
- 首次完整回归586通过、1失败、2跳过；新增DNS正例夹具用了不符合原组合条件的Image。修正为已有报告支持的Lab03-01.exe字段，保留断言；补充3项API档位测试后完整重跑通过。失败日志保留。
- 当前准入和覆盖CLI退出0：973/40个隔离候选、启用0；已知18个课程条目，静态20/日志27条关联一致性问题0；真实验证仍0。

没有执行真实样本、连接虚拟机或新增真实日志扫描。原始完整课程范围、缺失静态/非身份行为特征、ML资产和独立1000+1000评测仍待补。现有图片/记录的一致性不等于原样本、日志或独立检测验证。

## 复现

```powershell
$env:PYTHONPATH='backend;.'
$env:PYTHONUTF8='1'
$env:AEGISAV_RULE_PROFILE='public'
$env:AEGISAV_LARGE_FILES='0'
$env:AEGISAV_RULE_CACHE='0'
python -B -m pytest backend/tests -q
python -B -m unittest discover -s quality/next_stage -p 'test_*.py' -v
cd frontend
npm run typecheck
npm run build
```

根目录PUBLIC_SOURCE_MANIFEST保留上游公开导出历史，并增加本地兼容说明；当前完整源码身份以DELIVERY_MANIFEST为准。验收、来源和证据索引已同步；历史记录不冒充本轮结果。

## 下一轮继续开发指令

```text
使用2026-12-02兼容版完整源码，先核对DELIVERY_MANIFEST、VERIFICATION和Git状态。当前基线49fb037，不再从ea66a72或旧985文件整包覆盖。继续独立分支，不合并、不推送。
保留远端12条通用Sigma及本地课程15/报告12条，三档14/29/41；同时保留两种来源字段、v2元数据、DNS和模块加载路由、受控正则、缓存校验、深色界面与Next16.4.6。候选973 YARA/40 Sigma仍隔离，不自动启用。
先复现590项后端与66项审查测试、类型检查和构建。新的特征、真实评测、健康状态及性能结论必须有本轮实际证据；课程范围、原始日志、冻结ML模型和1000+1000独立评测未完成。普通宿主继续仅用无害夹具，暂不连接VM。后续变更提供完整源码、可重放差异、回滚验证及分层验收状态。
```
