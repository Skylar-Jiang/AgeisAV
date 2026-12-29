"""Audit, verify and export course metadata offline. Never open sample files."""
import argparse
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from top_audit import TopAudit

FILES = ("status.json", "members.jsonl", "reports.jsonl.gz", "positions.jsonl.gz", "audit.json")
ENGINES = ("sha256", "fuzzy", "yara_x", "sigma_static", "clamav", "lightgbm")


def utc():
    return datetime.now(timezone.utc).isoformat()


def filehash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def paired(folder, profile):
    with (folder / "members.jsonl").open("rb") as members, gzip.open(folder / "reports.jsonl.gz") as traces:
        for i, (a, b) in enumerate(zip(members, traces, strict=True), 1):
            row, detail = json.loads(a), json.loads(b)
            require(detail["sequence"] == i and detail["member"] == row["member"]
                    and detail["status"] == row["status"] and detail["profile"] == profile,
                    f"Trace mismatch at row {i}")
            if row["status"] in ("member_processed", "container_processed"):
                report = detail.get("report")
                if report is None:
                    report = detail["exception_fallback"]
                else:
                    require(report["cached"] is False and row["sha256"] == report["sha256"],
                            f"Unverified scan at row {i}")
                require(row["profile_id"] == profile and set(row["engines"]) == set(report["engines"])
                        == set(ENGINES) and all(row["engines"][k]["status"] == report["engines"][k]["status"]
                                                for k in ENGINES), f"Engine mismatch at row {i}")
            yield row, detail


def recount(folder, status):
    roots = TopAudit(status["archive"])
    rows = fallback = 0
    for row, detail in paired(folder, status["profile_id"]):
        roots.add(row["member"], row["status"])
        rows += 1
        fallback += int("exception_fallback" in detail)
    return dict(rows=rows, fallback=fallback, **roots.finish())


def audit(folder):
    status = read(folder / "status.json")
    require(status["state"] == "finished" and status["archive_walk_completed"], "Unfinished archive")
    tool = Path(__file__).resolve().parents[1] / "quality" / "audit_members.py"
    subprocess.run([sys.executable, "-B", str(tool), str(folder / "members.jsonl"),
                    "--reference", str(folder / "status.json"), "--output", str(folder / "audit.json")],
                   check=True)
    summary = read(folder / "audit.json")
    require(summary["matches_reference_report_digest"] and not summary["malformed_lines"]
            and summary["last_line_terminated"], "Invalid member report")
    counts = recount(folder, status)
    require(counts["rows"] == summary["valid_rows"], "Wrong row count")
    with gzip.open(folder / "positions.jsonl.gz") as positions:
        chunks = sum(1 for line in positions if json.loads(line)["positions"])
    receipt = dict(profile=status["profile_id"], verified_utc=utc(), sample_execution=False,
                   position_chunks=chunks, files={name: filehash(folder / name) for name in FILES}, **counts)
    require(receipt["files"]["members.jsonl"] == status["report_sha256"], "Report changed during audit")
    tmp = folder / "receipt.pending"
    with tmp.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
    tmp.replace(folder / "receipt.json")
    return receipt


def verify(folder):
    receipt = read(folder / "receipt.json")
    require(set(receipt["files"]) == set(FILES), "Unexpected report set")
    for name in FILES:
        path = folder / name
        require(not path.is_symlink() and filehash(path) == receipt["files"][name], f"Bad digest for {name}")
    status = read(folder / "status.json")
    require(status["state"] == "finished" and status["archive_walk_completed"]
            and status["profile_id"] == receipt["profile"] and receipt["top_level_rows"] == 65536
            and status["report_sha256"] == receipt["files"]["members.jsonl"], "Unverified archive")
    return receipt


def safe(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def evidence(engine):
    def label(item):
        if isinstance(item, dict):
            return item.get("feature_set") or item.get("rule_id") or item.get("signature") or item.get("sha256") or item
        return item
    return " | ".join(str(label(item)) for item in engine.get("evidence", []))


def export_csv(folder, receipt):
    headings = ["序号", "成员路径", "处理状态", "SHA256", "大小（字节）", "类型", "判定", "融合",
                "去除ClamAV", "告警引擎", "检查覆盖", "容器覆盖", "耗时毫秒", "TLSH", "SSDeep",
                "模型得分", "模型阈值", "YARA有效特征", "Sigma有效特征", "PDF附加检查缺口", "UTC记录时间"]
    columns = ["状态", "证据", "原因", "风险", "耗时毫秒", "引擎版本", "资产版本"]
    tmp = folder / "index.tmp"
    count = 0
    with tmp.open("x", encoding="utf-8-sig", newline="") as fp:
        writer = csv.writer(fp)
        writer.writerow(headings + [k + "_" + c for k in ENGINES for c in columns])
        for r, q in paired(folder, receipt["profile"]):
            count += 1
            rep = q.get("report") or {}
            engines = rep.get("engines", r.get("engines", {}))
            ml = engines.get("lightgbm", {})
            fusion = r.get("fusion", {})
            fuzzy = engines.get("fuzzy", {}).get("hashes") or {}
            flags = r.get("feature_review", {})
            positive = [k for k in ENGINES if k != "sigma_static" and
                        engines.get(k, {}).get("risk_signal") in ("suspicious", "malicious")]
            row = [count, r["member"], r["status"], r.get("sha256"), r.get("size_bytes"),
                   r.get("file_analysis", {}).get("file_type"), rep.get("verdict"), fusion.get("full"),
                   fusion.get("without_clamav"), "|".join(positive), r.get("coverage_status"),
                   r.get("container_coverage"), r.get("scan_ms"), fuzzy.get("tlsh"), fuzzy.get("ssdeep"),
                   ml.get("score"), ml.get("threshold"), flags.get("yara_feature"), flags.get("sigma_feature"),
                   str((rep.get("static_views") or {}).get("gaps") or ""), q["recorded_at"]]
            for k in ENGINES:
                e = engines.get(k, {})
                row.extend([e.get("status"), evidence(e), e.get("reason"), e.get("risk_signal"),
                            e.get("elapsed_ms"), e.get("engine_version"), e.get("artifact_version")])
            writer.writerow([safe(v) for v in row])
        require(count == receipt["rows"], "CSV count mismatch")
    tmp.replace(folder / "index.csv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    receipt = verify(args.folder)
    counts = recount(args.folder, read(args.folder / "status.json"))
    require(all(receipt[k] == v for k, v in counts.items()), "Receipt does not match ordinal audit")
    print(json.dumps(counts))
    if args.csv:
        export_csv(args.folder, receipt)
