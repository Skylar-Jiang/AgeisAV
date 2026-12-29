"""Offline metadata tests. No libarchive, VM or sample inputs required."""
import csv
import gzip
import json
from pathlib import Path

import pytest

RUNTIME = Path(__file__).resolve().parents[2] / "course-runtime"


@pytest.fixture
def runtime(monkeypatch):
    monkeypatch.syspath_prepend(str(RUNTIME))
    import queue_scan
    import reports
    return queue_scan, reports


def test_diagnostic_before_container_counts_once(runtime):
    _, reports = runtime
    audit = reports.TopAudit("demo.zip", 2)
    for path, status in [
        ("demo.zip!/1:a!/1:b", "member_read_error"),
        ("demo.zip!/1:a", "archive_error"),
        ("demo.zip!/1:a", "container_processed"),
        ("demo.zip!/2:z", "member_processed"),
    ]:
        audit.add(path, status)
    summary = audit.finish()
    assert summary["top_level_rows"] == 2
    assert summary["top_level_diagnostics"] == {"archive_error": 1}
    assert summary["top_level_diagnostic_ordinals"] == [1]


@pytest.mark.parametrize("bad", ["duplicate", "missing", "path", "role", "range", "status"])
def test_invalid_coverage_is_rejected(runtime, bad):
    _, reports = runtime
    audit = reports.TopAudit("demo.zip", 1)
    audit.add("demo.zip!/1:a", "archive_error")
    with pytest.raises(ValueError):
        if bad != "missing":
            path = {"range": "2:a", "path": "1:b"}.get(bad, "1:a")
            status = {"status": "unknown", "role": "member_processed"}.get(bad, "container_processed")
            audit.add("demo.zip!/" + path, status)
            if bad == "duplicate":
                audit.add("demo.zip!/1:a", status)
        audit.finish()


def test_workers_only_profile_change(runtime):
    queue, reports = runtime
    original = dict(scan_workers=2, rule_profile="archive2025_candidates", engines=list(reports.ENGINES))
    control = dict(state="finished", archive_walk_completed=True, scan_profile=original,
                   profile_id=queue.profile_id(original))
    fast = dict(original, scan_workers=4)
    queue.validate_profile(fast, control)
    for change in (dict(scan_workers=3), dict(engines=["yara_x"]), dict(rule_profile="public")):
        with pytest.raises(ValueError):
            queue.validate_profile({**fast, **change}, control)


def test_export_checks_trace_and_preserves_gaps(runtime, tmp_path):
    _, reports = runtime
    engines = {key: dict(status="no_match", evidence=[]) for key in reports.ENGINES}
    engines["clamav"] = dict(status="matched", risk_signal="malicious", evidence=["=unsafe"])
    rows = [dict(member="test.zip!/1:x", status="member_processed", sha256="a"*64,
                 profile_id="p", engines=engines),
            dict(member="test.zip!/2:y", status="member_read_error")]
    trace = [dict(member=r["member"], status=r["status"], profile="p", sequence=i, recorded_at="utc")
             for i, r in enumerate(rows, 1)]
    trace[0]["report"] = dict(sha256="a"*64, cached=False, engines=engines)
    (tmp_path / "members.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    with gzip.open(tmp_path / "reports.jsonl.gz", "wt") as stream:
        for row in trace:
            print(json.dumps(row), file=stream)
    reports.export_csv(tmp_path, {"rows": 2, "profile": "p"})
    with (tmp_path / "index.csv").open(encoding="utf-8-sig", newline="") as stream:
        first, gap = csv.DictReader(stream)
    assert first["clamav_证据"] == "'=unsafe"
    assert first["告警引擎"] == "clamav"
    assert gap["处理状态"] == "member_read_error"
    with pytest.raises(ValueError):
        list(reports.paired(tmp_path, "wrong-profile"))
    with gzip.open(tmp_path / "reports.jsonl.gz", "wt") as stream:
        print(json.dumps(trace[0]), file=stream)
    with pytest.raises(ValueError):
        list(reports.paired(tmp_path, "p"))


def test_finished_run_requires_verified_receipt(runtime, tmp_path, monkeypatch):
    queue, reports = runtime
    entries = [dict(archive=name, sha256="a"*64, bytes=1) for name in queue.ORDER]
    (tmp_path / "archives.json").write_text(json.dumps(entries))
    (tmp_path / "control-status.json").write_text("{}")
    (tmp_path / "results" / queue.ORDER[0]).mkdir(parents=True)
    monkeypatch.setattr(queue, "isolation", lambda: None)
    with pytest.raises(FileNotFoundError, match="receipt.json"):
        queue.run_queue(tmp_path)
    with pytest.raises(ValueError):
        queue.validate_manifest(entries[::-1])


def test_receipt_cannot_request_other_files(runtime, tmp_path):
    _, reports = runtime
    (tmp_path / "receipt.json").write_text(json.dumps({"files": {"../elsewhere": "x"}}))
    with pytest.raises(ValueError, match="Unexpected report set"):
        reports.verify(tmp_path)
