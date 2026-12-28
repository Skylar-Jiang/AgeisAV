import hashlib
import importlib.util
import io
import json
import sqlite3
import time
import zipfile
import zlib
import gzip
from collections import Counter, deque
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
def batch_module(request):
    path = Path(__file__).resolve().parents[2] / "course-runtime" / "scan.py"
    spec = importlib.util.spec_from_file_location("course_scan_test", path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except OSError as exc:
        if request.node.name.startswith("test_actual_libarchive"):
            pytest.skip(f"libarchive unavailable: {exc}")
        # The checkpoint and accounting tests never call the native ZIP reader.
        from unittest.mock import patch
        with patch("ctypes.CDLL"):
            spec.loader.exec_module(mod)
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
    run.workers, run.pool = 1, None
    run.pending, run.pending_bytes = deque(), 0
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
             "feature_review": scanner_module.review_flags({}),
             "engines": {name: {"status": "no_match", "risk_signal": None} for name in batch_module.ENGINE_NAMES}}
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

def test_archive_profile_routes_html_and_keeps_sigma_separate(monkeypatch):
    monkeypatch.setenv("AEGISAV_RULE_PROFILE", "archive2025_candidates")
    monkeypatch.delenv("AEGISAV_ENABLE_GENERIC_YARA", raising=False)
    scanner = scanner_module.build_course_scanner()
    scanner.clamav_engine = None
    tokens = json.loads((Path(__file__).parent / "fixtures/multiformat_tokens.json").read_bytes())
    data = (" ".join(tokens["Aegis_HTML_ArrayCoercion"]) + " [INERT] " + "[]+" * 36).encode()
    report = scanner.scan(data)
    assert report["engines"]["yara_x"]["status"] == "matched"
    assert report["engines"]["clamav"]["status"] == "unavailable"
    assert report["engines"]["sigma_static"]["status"] == "no_match"
    assert report["feature_review"]["own_yara"]
    assert len(scanner.sigma.rules) == 287
    preflight = (Path(__file__).resolve().parents[2] / "course-runtime/preflight.py").read_text(encoding="utf-8")
    assert '"yara": %d, "sigma": 287}' % len(scanner.yara_engine.metadata) in preflight
    scanner.sigma.limit = 1
    assert scanner.sigma.scan(data)["status"] == "size_limit"

def test_checkpoint_roundtrip_and_drift(batch_module, engines, monkeypatch, tmp_path):
    mod = batch_module
    monkeypatch.setattr(mod, "build_course_scanner", lambda: batch_fixture(mod, engines).scanner)
    def make(name):
        folder = tmp_path / name
        folder.mkdir()
        run = mod.Batch(folder, b"", "PASS boot=abc-123")
        run.archive_name = "benign-control.zip"
        run.archive_digest = "a"*64
        run.freeze_profile()
        run.report = io.StringIO()
        return run

    first = make("old")
    first.scan_member("entry", b"inert")
    raw = first.report.getvalue().encode()
    (first.output / "members.jsonl").write_bytes(raw)
    first.report_digest = hashlib.sha256(raw).hexdigest()
    first.status("finished")
    resumed = make("new")
    for field, changed in (("isolation", "PASS boot=abc"), ("archive_name", "other.zip"),
                           ("profile_id", "stale"), ("archive_digest", "b"*64)):
        value = getattr(resumed, field)
        setattr(resumed, field, changed)
        with pytest.raises(ValueError):
            resumed.open_checkpoint(first.output, first.archive_digest)
        setattr(resumed, field, value)
    resumed.open_checkpoint(first.output, first.archive_digest)
    try:
        resumed.scan_member("entry", b"inert")
        row = json.loads(resumed.report.getvalue())
        assert row["reused"] and "scan_ms" not in row
        assert row["fusion"] == {"full": "no_alert", "without_clamav": "no_alert"}
        resumed.clamav.artifact_version = "different"
        with pytest.raises(RuntimeError, match="profile_changed"):
            resumed.scan_member("entry", b"inert")
    finally:
        resumed.previous.close()


def test_fusion_and_review_are_independent(batch_module, engines):
    run = batch_fixture(batch_module, engines)
    run.scanner.sigma = FakeEngine("sigma_static")
    run.scanner.sigma.scan = lambda data: engine_result("sigma_static", "matched", engine_version="test",
        evidence=[{"rule_id": "pair", "rule_kind": "heuristic"}])
    yara, clam, _ = engines
    yara.scan = lambda data: engine_result("yara_x", "matched", engine_version="test",
        evidence=[{"rule_id": "helper", "informational": True}])
    clam.status = "timeout"
    run.scan_member("first", b"test")
    first = json.loads(run.report.getvalue())
    assert first["fusion"] == {"full": "incomplete", "without_clamav": "no_alert"}
    assert first["feature_review"]["sigma_feature"] and not first["feature_review"]["yara_feature"]
    clam.status = "matched"
    run.scan_member("second", b"second")
    assert run.counts["clamav_only_alert"] == 1
    assert run.counts["alert_or_sigma_review"] == 2
    assert run.counts["feature_union"] == 2


def test_candidate_origins_are_not_lost():
    flags = scanner_module.review_flags
    for origin in ("feedback_candidate", "project_authored_reviewed_candidate", "report_candidate"):
        result = flags({"yara_x": {"evidence": [{"rule_id": "r", "rule_kind": "heuristic", "rule_origin": origin}]}})
        assert result["candidate_yara"] and result["yara_feature"] and not result["own_yara"]
    for origin in ("public", "upstream_derived_reviewed_candidate"):
        result = flags({"yara_x": {"evidence": [{"rule_id": "r", "rule_kind": "heuristic", "rule_origin": origin}]}})
        assert result["yara_feature"] and not result["candidate_yara"] and not result["own_yara"]


def test_checkpoint_fingerprints_every_loaded_module(batch_module, engines, monkeypatch, tmp_path):
    import os
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[2]
    code = ("import sys; from aegisav.course_scanner import build_course_scanner; build_course_scanner(); "
            "print(*(m.split('.')[1] + '.py' for m in sys.modules if m.startswith('aegisav.')))")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(root / "backend"), *sys.path]),
               AEGISAV_RULE_PROFILE="archive2025_candidates",
               AEGISAV_ENABLE_GENERIC_YARA="0")
    loaded = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
    monkeypatch.setattr(batch_module, "build_course_scanner", lambda: batch_fixture(batch_module, engines).scanner)
    run = batch_module.Batch(tmp_path, b"", "PASS boot=abc-123")
    assert set(loaded.stdout.split()) <= set(run.source_versions)


def test_course_sigma_wide_nocase_fullword_and_timeout(monkeypatch):
    import yara_x
    from aegisav import course_static_sigma, static_sigma
    text = {"kind": "text", "value": "InertMarker", "ascii": True, "wide": True, "nocase": True, "fullword": True}
    recipe = {"feature_set": "t", "patterns": {"a": text}, "predicates": {},
              "detection": {"a": {"Pattern_a": "present"}, "condition": "a"}}
    rule = {"id": "r", "detection": recipe["detection"], "x_aegisav": {"feature_set": "t", "rule_kind": "heuristic"}}
    packs = iter([([rule], {"t": recipe}), ([], {})])
    monkeypatch.setattr(static_sigma, "load_assets", lambda root: next(packs))
    sigma = course_static_sigma.CourseSigma()
    assert sigma.guards and not sigma.always
    for data, hit in ((b"x INERTmarker y", True), ("\0inertMARKER\0".encode("utf-16le"), True),
                      (b"xInertMarkery", False), (b"InertMarke", False), (b"", False)):
        assert bool(sigma.matches(data)) is hit
        assert sigma.matches(data) == static_sigma.analyze(data, ([rule], {"t": recipe}))["matches"]

    def expire(data):
        raise yara_x.TimeoutError("budget")
    monkeypatch.setattr(sigma, "matches", expire)
    result = sigma.scan(b"x")
    assert result["status"] == "timeout" and not result["evidence"] and result["risk_signal"] is None


def flate_pdf(text):
    body = zlib.compress(text)
    return (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(body)).encode() + b" /Filter /FlateDecode >>\nstream\n"
            + body + b"\nendstream\nendobj\n%%EOF\n")


def test_pdf_flate_view_adds_rules_without_changing_raw_status(engines):
    yara, clam, ml = engines
    marker = b"decoded-only-marker"
    def scan(data):
        hits = [{"rule_id": "raw", "rule_origin": "course"}]
        if marker in data:
            hits.append({"rule_id": "decoded", "rule_origin": "course"})
        return engine_result("yara_x", "matched", engine_version="test", evidence=hits, risk_signal="suspicious")
    yara.scan = scan
    scanner = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml, cache_capacity=0)
    data = flate_pdf(marker)
    assert marker not in data
    report = scanner.scan(data)
    evidence = report["engines"]["yara_x"]["evidence"]
    assert [(e["rule_id"], e.get("view")) for e in evidence] == [("raw", None), ("decoded", "pdf_flate")]
    assert report["static_views"]["streams"] == 1 and report["static_views"]["gaps"] == {}
    assert report["size_bytes"] == len(data)
    broken = scanner.scan(data.replace(b"endstream", b"end-strea"))
    assert broken["static_views"]["gaps"] and broken["engines"]["yara_x"]["status"] == "matched"
    assert "static_views" not in scanner.scan(b"plain text")


def test_pdf_view_failure_never_erases_raw_result(engines):
    yara, clam, ml = engines
    normal = yara.scan
    def scan(data):
        if b"AEGISAV_PDF_FLATE_VIEW" in data:
            return engine_result("yara_x", "timeout", engine_version="test")
        return normal(data)
    yara.scan = scan
    scanner = StaticScanner(HashDatabase.from_records([]), yara, clam, ml_engine=ml, cache_capacity=0)
    report = scanner.scan(flate_pdf(b"content"))
    assert report["engines"]["yara_x"]["status"] == "no_match"
    assert report["static_views"]["gaps"] == {"pdf_view_yara_x_timeout": 1}


def test_parallel_members_keep_order_counts_and_gaps(batch_module, engines):
    from concurrent.futures import ThreadPoolExecutor
    serial, parallel = batch_fixture(batch_module, engines), batch_fixture(batch_module, engines)
    scan = parallel.scanner.scan
    def uneven(data):
        time.sleep(.03 if data.endswith(b"0") else 0)
        return scan(data)
    parallel.scanner.scan = uneven
    parallel.workers, parallel.pool = 3, ThreadPoolExecutor(3)
    for run in (serial, parallel):
        for i in range(20):
            run.scan_member(f"m{i}", b"content %d" % i)
            if i == 9:
                run.record_gap("gap", "skipped_unsafe_path")
        run.scan_member("same", b"content 0", role="container", container_coverage="incomplete")
        run.drain()
    parallel.pool.shutdown()
    def rows(run):
        return [(r["member"], r["status"], r.get("sha256"), r.get("fusion"))
                for r in map(json.loads, run.report.getvalue().splitlines())]
    assert rows(serial) == rows(parallel) and len(rows(parallel)) == 22
    assert serial.counts == parallel.counts
    assert parallel.pending_bytes == 0


def test_parallel_pending_bytes_are_bounded(batch_module, engines, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    monkeypatch.setattr(batch_module, "MAX_PENDING_BYTES", 100)
    run = batch_fixture(batch_module, engines)
    run.workers, run.pool = 4, ThreadPoolExecutor(4)
    for i in range(6):
        run.scan_member(f"m{i}", b"%060d" % i)
        assert len(run.pending) == 1
    run.drain()
    run.pool.shutdown()
    assert run.counts["member_processed"] == 6
