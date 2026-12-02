# 构建与复现（候选版）
基线 ea66a72b13d1ebb40fb986e8d398dbdb9c80708f。请从原交接包 repo/AgeisAV_latest.git.bundle 克隆，建立分支后应用本包源文件增量或使用本包完整源树。原始 PUBLIC_SOURCE_MANIFEST.json 保留历史身份；重新发布前须按原有 reviewed-source 门禁复核并更新，不得简单取消校验。

## 依赖（可信的本地开发环境）
Python 3.12，按 requirements-win-py312.txt/pyproject.toml 安装项目与 test 依赖；前端使用已有 lockfile。当前前端 16.4.0 **仍有已知依赖风险，不应作为正式发布构建**。联网后在 frontend 执行：`npm install --save-exact --ignore-scripts next@16.4.6 --registry=https://registry.npmjs.org`，核对 package.json/lockfile 差异及官方公告，再 `npm ci`、`npm audit --json --registry=https://registry.npmjs.org`、`npm run typecheck`、`npm run build`。审计错误不等于无漏洞。

## 安全测试与启动
在源码根目录，按 README 配置本机回环服务、访问密钥、非管理员 worker；不改变现有本地认证、进程隔离和私有路径约束。PowerShell 设置 `$env:PYTHONPATH='backend'`，运行 `python -m pytest -q`。本轮已执行的独立逻辑测试：`python -m pytest -q backend/tests/test_behavior.py backend/tests/test_course_profiles_new.py`；非管理员执行 `python -m pytest -q backend/tests/test_behavior_cli.py backend/tests/test_course_sigma_demo.py`。需额外运行 `backend/tests/test_course_yara_profiles.py`（本轮未编译）。`python -m aegisav.rules_cli --rules rules/yara --metadata rules/yara/metadata.json --profile course`；报告候选用 `--profile report_candidates`。成功编译后仍需真实数据准入。

静态规则配置：启动服务前设 `$env:AEGISAV_RULE_PROFILE='course'`（或 `report_candidates`；默认 public）；需要重启服务和 worker。行为导入在 GUI 选择配置，CLI 可用 `python -m aegisav.behavior_cli <已有日志> --output <源码外新路径> --profile course`，默认 public。行为配置独立于静态扫描配置，不自动声称静态规则已验收。候选大文件模式：启动前设 `$env:AEGISAV_LARGE_FILES='1'`，默认 0；超过 16 MiB 的模糊哈希弃权。大文件实际扫描须先验证，候选模式不能当正式版。

评测工具 `python quality/cohort_eval.py --manifest <私有清单.json> --source-root <授权本地文件目录> --output <源码及样本目录外的新路径> --benign-only`；非良性评测仅在既有授权隔离 Ubuntu VM 内、按原有工具显式标志运行，不执行扫描对象。参考模板 `cohort_manifest.template.json`。不要提交原始恶意样本、密钥、私有数据库。`PYTHONPATH=backend python quality/behavior_ab.py` 需包含基线 Git 历史，仅测合成日志解析开销。

回退：静态/行为配置均使用 public，取消大文件候选环境变量；完整源码回退至交接 bundle 的 ea66a72。不要将本候选部署到公网。
