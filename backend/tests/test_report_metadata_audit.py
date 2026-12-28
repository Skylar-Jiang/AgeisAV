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
    assert result["unique_sha256_with_both_alert_and_no_alert_records"] == 0
    assert result["fusion_counts"]["full_unknown"] == 2
    # A historical report must read as undecided, never as zero alerts.
    assert result["unique_sha256_without_fusion_decision"] == 1
    assert result["engine_statuses"]["yara_x"] == {"absent": 2}
    assert result["actual_rescans_performed"] == 0


def test_audit_separates_reuse_containers_and_information(tmp_path):
    from quality.audit_members import audit
    base = {"profile_id": "v3", "status": "member_processed", "sha256": "b"*64,
            "fusion": {"full": "no_alert", "without_clamav": "no_alert"},
            "engines": {"yara_x": {"status": "matched", "risk_signal": None}}, "scan_ms": 8}
    hit = dict(base, scan_ms=20, feature_review={"candidate_yara": True, "sigma_feature": True,
                                                "yara_feature": True, "feature_union": True},
               fusion={"full": "alert", "without_clamav": "alert"},
               engines={"yara_x": {"status": "matched", "risk_signal": "suspicious"},
                        "sigma_static": {"status": "matched", "risk_signal": None}})
    report = tmp_path / "report.jsonl"
    rows = [base, hit, dict(base, reused=True, scan_ms=900), dict(hit, status="container_processed")]
    report.write_text("".join(json.dumps(row)+"\n" for row in rows))
    result = audit(report)
    assert result["fresh_leaf_scan_ms"] == {"count": 2, "p50": 8, "p95": 20}
    assert result["sole_positive_engine"] == {"yara_x": 1}
    assert result["fusion_counts"]["full_alert"] == result["feature_files"]["feature_union"] == 1
    assert result["unique_sha256_with_both_alert_and_no_alert_records"] == 1
