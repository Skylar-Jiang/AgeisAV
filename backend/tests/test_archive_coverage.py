import json
from types import SimpleNamespace

import pytest

from vm.archive_coverage import collect, score


def report():
    engines = {k: dict(status="no_match", artifact_version="v1", risk_signal=None)
               for k in ("sha256", "fuzzy", "yara_x", "clamav", "lightgbm")}
    engines["clamav"].update(status="matched", risk_signal="suspicious")
    return dict(engines=engines, verdict="suspicious")


def test_ablation_separates_public_and_incomplete_evidence():
    r = report()
    assert score(r)["full"] == "alert"
    assert score(r)["without_clamav"] == "no_alert"
    r["engines"]["lightgbm"]["status"] = "skipped"
    assert score(r)["without_clamav"] == "incomplete"
    yara = r["engines"]["yara_x"]
    yara.update(status="matched", risk_signal="suspicious", evidence=[
        dict(rule_id="Public", rule_origin="public"),
        dict(rule_id="Info", rule_origin="project", informational=True)])
    assert score(r)["without_clamav"] == "alert"
    assert score(r)["own_yara"] == "no_alert"
    yara["evidence"].append(dict(rule_id="Own", rule_origin="course"))
    assert score(r)["rules"] == "Own"
    r["engines"]["clamav"].update(status="error", risk_signal=None)
    assert score(r)["full"] == "alert"
    assert score(r)["gaps"] == "clamav|lightgbm"


def test_projection_binding_and_no_double_count(tmp_path):
    (tmp_path / "projection-plan.json").write_text(json.dumps(dict(
        original_archive_sha256="source", indices=[0], out_of_scope=[])))
    (tmp_path / "batch-0.json").write_text(json.dumps(dict(archive_sha256="projection")))
    rows = [dict(archive_sha256="projection", sample_indices=[0]),
            dict(index=0, size_bytes=42, sha256="a"*64, status="completed", report=report()),
            dict(completed=True, archive_stable=True)]
    log = tmp_path / "pilot.jsonl"
    log.write_text("\n".join(map(json.dumps, rows)))
    batches = [(tmp_path, log)]
    entries = [SimpleNamespace(file_size=42)]
    assert collect(entries, "source", batches)[0]["without_clamav"] == "no_alert"
    with pytest.raises(ValueError, match="Duplicate"):
        collect(entries, "source", batches * 2)
    with pytest.raises(ValueError, match="bound"):
        collect(entries, "different", batches)
    rows[0]["defer_ml"] = True
    log.write_text("\n".join(map(json.dumps, rows)))
    with pytest.raises(ValueError, match="bound"):
        collect(entries, "source", batches)
