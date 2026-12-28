import hashlib
import importlib.util
import io
import json
import sqlite3
import time
import zipfile
import gzip
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegisav import course_scanner as scanner_module, course_hashes as hashes
from aegisav.hashes import HashDatabase
from aegisav.course_scanner import StaticScanner, engine_result
from aegisav.file_features import inspect_file


class FakeEngine:
    def __init__(self, name, status="no_match"):
        self.name = name
        self.status = status
        self.calls = []
        self.engine_version = "fixture"
        self.artifact_version = "fixture-v1"

    def probe(self):
        return True

    def scan(self, data):
        self.calls.append(data)
        return engine_result(self.name, self.status, engine_version=self.engine_version,
                             artifact_version=self.artifact_version,
                             evidence=[{"signature": "fixture-only"}] if self.status == "matched" else [],
                             risk_signal="suspicious" if self.status == "matched" else None)


@pytest.fixture
def engines(monkeypatch):
    monkeypatch.setattr(hashes, "_compute_fuzzy_details", lambda *_: ({"tlsh": "fixture", "ssdeep": None}, {}))
    def pe_validation(data):
        if data != b"MZfixture":
            raise ValueError("fixture invalid")
    monkeypatch.setattr(scanner_module, "validate_pe", pe_validation)
    return [FakeEngine("yara_x"), FakeEngine("clamav"), FakeEngine("lightgbm")]


@pytest.mark.parametrize("data", [b"ordinary text", b"%PDF-1.7\n<< /URI >>", b"MZbad", b"\0\xff", b""])
def test_non_pe_has_five_explicit_results(engines, data):
    yara, clam, ml = engines
    db = HashDatabase.from_records([{"sha256": hashlib.sha256(data).hexdigest(), "source": "fixture"}])
    report = StaticScanner(db, yara, clam, ml_engine=ml).scan(data)
    assert set(report["engines"]) == {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}
    assert report["engines"]["sha256"]["status"] == "matched"
    assert yara.calls == [data] and clam.calls == [data] and not ml.calls
    assert report["engines"]["lightgbm"]["status"] == "not_applicable"


def test_validated_pe_still_routes_model(engines):
    yara, clam, ml = engines
    r = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml).scan(b"MZfixture")
    assert r["file_analysis"]["pe_valid"]
    assert ml.calls == [b"MZfixture"]


def test_fuzzy_failure_does_not_erase_exact_or_other_engines(monkeypatch, engines):
    data = b"fixture"
    monkeypatch.setattr(hashes, "_compute_fuzzy_details", lambda *_: (
        {"tlsh": None, "ssdeep": None}, {"ssdeep": "fixture_error"}))
    yara, clam, ml = engines
    r = StaticScanner(HashDatabase.from_records([{"sha256": hashlib.sha256(data).hexdigest(), "source": "fixture",
                                                  "verdict": "malicious"}]), yara, clam, ml_engine=ml).scan(data)
    assert r["verdict"] == "malicious"
    assert r["engines"]["fuzzy"]["status"] == "error"
    assert r["engines"]["yara_x"]["status"] == "no_match"
    assert r["scan_coverage"]["byte_engines"] == "incomplete"


def test_fuzzy_large_budget_preserves_exact(monkeypatch):
    monkeypatch.setattr(hashes, "_compute_fuzzy_details", lambda *_: pytest.fail("too large"))
    db = HashDatabase.from_records([])
    report = hashes.hash_scan(b"abc", db, max_fuzzy_bytes=2)
    assert report["exact"]["status"] == "no_match"
    assert report["fuzzy"]["reason"] == "fuzzy_byte_budget"


def test_feature_review_is_not_malicious_verdict(engines):
    yara, clam, ml = engines
    report = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml).scan(
        b"%PDF-1.7\n<< /OpenAction /JavaScript /JS >>")
    assert report["review_required"] and report["verdict"] == "undetermined"


def test_new_scan_tree_reaches_members(engines):
    yara, clam, ml = engines
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("hello.txt", b"hello")
    r = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml).scan_tree(out.getvalue())
    assert r["archive_coverage"]["status"] == "complete"
    assert r["archive_coverage"]["members"][0]["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert b"hello" in yara.calls


def test_course_rule_routing(monkeypatch):
    from aegisav import runtime
    pe = FakeEngine("yara_x")
    pe.metadata = {}
    base = SimpleNamespace(database=HashDatabase.from_records([]), yara_engine=pe,
                           clamav_engine=None, ml_engine=None, ssdeep_backend=None)
    monkeypatch.setattr(runtime, "build_scanner", lambda: base)
    monkeypatch.delenv("AEGISAV_RULE_PROFILE", raising=False)
    monkeypatch.delenv("AEGISAV_ENABLE_GENERIC_YARA", raising=False)
    build = scanner_module.build_course_scanner
    assert build().yara_engine.scan(b"text")["status"] == "not_applicable"
    monkeypatch.setenv("AEGISAV_ENABLE_GENERIC_YARA", "1")
    assert build().yara_engine.scan(b"%PDF-1.7\n<< /OpenAction /JavaScript /JS >>")["status"] == "matched"
    monkeypatch.setenv("AEGISAV_RULE_PROFILE", "multiformat")
    with pytest.raises(ValueError):
        build()
    monkeypatch.delenv("AEGISAV_ENABLE_GENERIC_YARA")
    assert build().yara_engine is pe


@pytest.fixture
def batch_module():
    path = Path(__file__).resolve().parents[2] / "course-runtime" / "scan.py"
    spec = importlib.util.spec_from_file_location("course_scan_test", path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except OSError as exc:
        pytest.skip(f"libarchive unavailable: {exc}")
    return mod


def batch_fixture(mod, engines):
    yara, clam, ml = engines
    run = mod.Batch.__new__(mod.Batch)
    run.scanner = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml, cache_capacity=0)
    run.clamav = clam
    run.password = b""
    run.counts = Counter()
    run.previous = None
    run.profile_record = None
    run.profile_id = "fixture-profile"
    run.retry_timeouts = False
    run.last = time.monotonic()
    run.report = io.StringIO()
    return run


def archive_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return out.getvalue()


def test_actual_libarchive_nested_fallback_and_name_mismatch(batch_module, engines):
    run = batch_fixture(batch_module, engines)
    raw = archive_bytes([("fake.zip", b"not archive"),
                         ("child.data", archive_bytes([("leaf.txt", b"leaf")])),
                         ("broken.zip", b"PK\x03\x04broken")])
    assert run.walk(raw, "root", kind="zip")
    rows = [json.loads(line) for line in run.report.getvalue().splitlines()]
    leaves = [r for r in rows if r["status"] == "member_processed"]
    containers = [r for r in rows if r["status"] == "container_processed"]
    assert len(leaves) == 2
    assert len(containers) == 2
    assert all(len(r["engines"]) == 5 for r in leaves+containers)
    assert {r["container_coverage"] for r in containers} == {"complete", "incomplete"}


def test_actual_libarchive_gzip(batch_module, engines):
    run = batch_fixture(batch_module, engines)
    if batch_module.support_gzip is None:
        pytest.skip("gzip support missing")
    assert run.walk(gzip.compress(b"harmless text"), "root.gz", kind="gzip")
    rows = [json.loads(line) for line in run.report.getvalue().splitlines()]
    assert len(rows) == 1 and rows[0]["sha256"] == hashlib.sha256(b"harmless text").hexdigest()


def test_actual_libarchive_nested_path_rejected(batch_module, engines):
    run = batch_fixture(batch_module, engines)
    assert run.walk(archive_bytes([("../escape", b"x"), ("ok.txt", b"y")]), "root")
    rows = [json.loads(line) for line in run.report.getvalue().splitlines()]
    assert any(r["status"] == "skipped_unsafe_path" for r in rows)
    assert sum(r["status"] == "member_processed" for r in rows) == 1


def test_checkpoint_rejects_old_or_incomplete_rows(batch_module):
    valid = {"status": "member_processed", "profile_id": "v2", "record_role": "leaf",
             "member": "ok", "sha256": "a"*64, "coverage_status": "complete_applicable",
             "engines": {name: {"status": "no_match"} for name in batch_module.ENGINE_NAMES}}
    old = dict(valid, profile_id="v1", member="old")
    missing = dict(valid, member="missing", engines={"clamav": {"status": "no_match"}})
    gap = dict(valid, member="gap", coverage_status="incomplete")
    db = sqlite3.connect(":memory:")
    batch_module.index_completed_rows(
        [(json.dumps(x)+"\n").encode() for x in (valid, old, missing, gap)], db, "v2")
    assert db.execute("select member from completed").fetchall() == [("ok",)]


def test_clam_timeout_retry_requires_matching_version(batch_module, engines):
    run = batch_fixture(batch_module, engines)
    run.retry_timeouts = True
    statuses = iter(["timeout", "no_match"])
    def timed(data):
        return engine_result("clamav", next(statuses), engine_version="fixture",
                             artifact_version="fixture-v1")
    run.clamav.scan = timed
    run.scan_member("x", b"fixture")
    row = json.loads(run.report.getvalue())
    assert row["engines"]["clamav"]["status"] == "no_match"
    assert len(row["engines"]["clamav"]["attempts"]) == 2


def test_scoped_yara_does_not_apply_pe_only_rules_to_text(engines):
    from aegisav.yara_scope import ScopedYara
    yara, clam, ml = engines
    yara.metadata = {}
    scoped = ScopedYara(yara)
    scanner = StaticScanner(HashDatabase.from_records([]), scoped, clam, ml_engine=ml)
    r = scanner.scan(b"ordinary text")
    assert yara.calls == []
    assert r["engines"]["yara_x"]["status"] == "not_applicable"
    assert r["engines"]["yara_x"]["reason"] == "generic_rules_not_enabled"
    assert r["scan_coverage"]["byte_engines"] == "incomplete"
    scanner.scan(b"MZfixture")
    assert yara.calls == [b"MZfixture"]


def test_enabled_generic_pack_is_separate_from_pe_pack(engines):
    from aegisav.yara_scope import ScopedYara
    yara, clam, ml = engines
    generic = FakeEngine("yara_x", "matched")
    generic.metadata = {}
    yara.metadata = {}
    scoped = ScopedYara(yara, generic, generic_state="compiled_candidate")
    r = StaticScanner(HashDatabase.from_records([]), scoped, clam, ml_engine=ml).scan(b"fixture")
    assert generic.calls == [b"fixture"] and not yara.calls
    assert r["engines"]["yara_x"]["scope"] == "generic_document_script_candidates"
    assert r["verdict"] == "suspicious"
