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

## 5. 四线程队列与逐文件报告

这是独立的批量入口。现有单包 `guest-job.sh` 的默认配置保持不变。新建批次时在隔离机内部署完整仓库、原生 SSDeep、ClamAV 和课程模型，使用上面的自检和对照流程。先检查 `control-status.json` 已完成，启用了 `archive2025_candidates`、大文件模式和同一套引擎资产。正式队列只允许工作线程数与对照不同。

在虚拟机的 `/home/malware/aegis-course-run` 内准备本地 `archive-password`、`control-status.json` 和 `archives.json`。清单是 JSON 数组，按 `Malware2023`、`Malware2024`、`Malware2025_1`、`Malware2025_2` 排序。每项填写以下字段。

| 字段 | 取值 |
|---|---|
| `archive` | 上述归档名，不带扩展名 |
| `mount` | 来宾系统中单独的只读挂载点绝对路径，包含同名 ZIP，要求 ro、noexec、nodev、nosuid |
| `bytes` | 归档字节数，整数 |
| `sha256` | 预先核对的 64 位小写十六进制摘要 |

从仓库根目录运行 `bash course-runtime/four.sh`。队列使用 4 个工作线程、350% CPU 配额、3 GiB 内存上限。预先挂载四包时可连续运行。只有一个光驱时，待前一包验收完成、队列因下一包介质不匹配而退出后，再换盘并重新运行。已完成目录逐项复核回执与摘要后跳过。缺回执、配置不一致或校验失败时停止，保留已有结果。运行过程中不要替换代码或切换线程数。

每包的 `results/<归档名>/` 包含原成员记录、完整引擎返回值 `reports.jsonl.gz`、补充 YARA 位置 `positions.jsonl.gz`、`status.json`、`audit.json` 和验收回执 `receipt.json`。只在本地保存报告，勿将样本、口令、清单或报告提交到仓库。

在仓库根目录对已取回的报告重新验收并导出 CSV（只读报告，无需打开样本）。

```sh
python course-runtime/reports.py /path/to/results/Malware2023 --csv
```

验收以 65,536 个顶层序号为准。每个序号只能有一条主记录，同路径的容器展开错误另计并保留。验收核对记录完整性，具体检测缺口看 `coverage_complete`、`incomplete_detection` 和 `audit.json` 的错误统计。
