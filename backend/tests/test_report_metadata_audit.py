import importlib.util
import json
from pathlib import Path

def test_audit_distinguishes_absent_and_no_match_and_duplicates(tmp_path):
    path = Path(__file__).resolve().parents[2] / "quality" / "audit_members.py"
    spec = importlib.util.spec_from_file_location("audit_report_fixture", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    row = {"status": "member_processed", "sha256": "a"*64, "aegisav": "non_pe",
           "engines": {"clamav": {"status": "matched", "evidence": ["fixture"]}}, "reused": True}
    second = dict(row, engines={"clamav": {"status": "no_match"}}, reused=False)
    report = tmp_path / "rows.jsonl"
    report.write_bytes((json.dumps(row)+"\n"+json.dumps(second)+"\n"+"{").encode())
    result = mod.audit(report, {"source_report_sha256": "b"*64})
    assert result["malformed_lines"] == 1
    assert not result["last_line_terminated"]
    assert not result["matches_reference_report_digest"]
    assert result["unique_valid_sha256"] == 1
    assert result["duplicate_occurrences"] == 1
    assert result["unique_sha256_with_both_alert_and_no_alert_records"] == 1
    assert result["engine_statuses"]["yara_x"] == {"absent": 2}
    assert result["actual_rescans_performed"] == 0
