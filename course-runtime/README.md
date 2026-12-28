# 课程归档扫描步骤

仅在断网的隔离 Ubuntu 中运行，压缩包只在虚拟机内打开。样本只读取，不执行。

## 1. 部署

使用同一个提交的 `backend/`、`rules/`、`experiments/native_ssdeep.c` 和 `course-runtime/`。
将 `scan.py`、`preflight.py`、`guest-job.sh` 放入 `/home/malware/aegis-course-run`，
再把同一份 `scan.py` 放入 `/opt/aegisav-course-run`。

已有任务在运行时不要替换文件。v4 不能续用 v3 的断点，请使用新的结果目录。
虚拟环境需要 PyYAML，旧环境可能没有安装。

## 2. 自检

```sh
cd /home/malware/aegis-course-run
AEGISAV_RULE_PROFILE=archive2025_candidates AEGISAV_LARGE_FILES=1 bash guest-job.sh preflight
```

最后一行必须是 `READY`。自检会核对依赖、规则数量（600 条 YARA，含 5 条辅助提示，287 条静态 Sigma）、
libarchive、ClamAV、模型和两份 `scan.py`。出现 `FAIL` 时先修复，不要开始扫描。

随后按原流程运行 `control` 和 `control-unit`。后者使用与正式任务相同的系统限制。

## 3. 正式扫描

`guest-job.sh launch` 的参数不变。以下环境变量需要与 `AEGISAV_RULE_PROFILE` 一起设置：

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `AEGISAV_SCAN_WORKERS` | `1` | 同时检查的成员数，可设 1 至 4 |
| `AEGISAV_CPU_QUOTA` | `30%` | 任务可用的 CPU，`200%` 表示两个核心 |
| `AEGISAV_LARGE_FILES` | `0` | 设为 `1` 时，静态 Sigma 的上限从 16 MiB 提高到 48 MiB |

专用虚拟机有 4 个核心时，建议使用 2 个并发成员、`200%` 配额和大文件模式。
默认的 30% 配额会明显拖慢扫描，也可能增加超时。并发数应与 clamd 的 `MaxThreads` 相配。
这些设置会写入配置指纹，中途更改后不能续扫。

## 4. 检查结果

```sh
python quality/audit_members.py members.jsonl --reference status.json --output audit.json
```

先查看 `status.json` 的 `state`、`full_incomplete` 和 `incomplete_detection`。引擎缺失或超时会记为不完整，
不能算作未检出。各字段含义见[批量统计口径](../docs/EVALUATION.md)。
