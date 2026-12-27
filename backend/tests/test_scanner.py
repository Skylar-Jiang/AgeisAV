import hashlib
import threading

import pytest

from aegisav.hashes import HashDatabase, compute_fuzzy
from aegisav.scanner import StaticScanner
from aegisav.yara_engine import load_yara_engine
from test_yara_rules import make_rules


@pytest.mark.parametrize("status,signal", [
    ("matched", "suspicious"), ("matched", None), ("no_match", None), ("error", None),
    ("unavailable", None), ("timeout", None),
])
def test_offline_ml_deferral_requires_confirmed_clamav_alert(pe_bytes, status, signal):
    from unittest.mock import Mock
    from aegisav.scanner import engine_result
    clam, ml = Mock(artifact_version="fixture"), Mock(artifact_version="fixture")
    clam.probe.return_value = status != "unavailable"
    clam.scan.return_value = engine_result("clamav", status, engine_version="1", risk_signal=signal)
    ml.scan.return_value = engine_result("lightgbm", "matched", engine_version="1", risk_signal="suspicious")
    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=clam, ml_engine=ml)
    report = scanner.scan(pe_bytes, defer_ml=True)
    assert report["verdict"] == "suspicious"
    if signal:
        ml.scan.assert_not_called()
        assert report["engines"]["lightgbm"]["status"] == "skipped"
        assert "lightgbm" in report["fusion"]["abstained_engines"]
    else:
        ml.scan.assert_called_once_with(pe_bytes)
    full = scanner.scan(pe_bytes)
    assert full["engines"]["lightgbm"]["status"] == "matched"


def test_slow_clamav_does_not_block_ml_until_completion(pe_bytes):
    from threading import Event
    from aegisav.scanner import engine_result
    ml_started = Event()

    class SlowClam:
        def scan(self, data):
            if not ml_started.wait(3):
                raise RuntimeError("ML never started")
            return engine_result("clamav", "matched", engine_version="1", risk_signal="suspicious")

    class Model:
        def scan(self, data):
            ml_started.set()
            return engine_result("lightgbm", "no_match", engine_version="1")

    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=SlowClam(), ml_engine=Model())
    report = scanner.scan(pe_bytes, defer_ml=True)
    assert report["engines"]["clamav"]["status"] == "matched"
    assert report["engines"]["lightgbm"]["status"] == "no_match"


def test_pdf_uses_generic_engines_and_can_cache_without_probing_pe_model():
    class GenericEngine:
        def __init__(self, name):
            self.name = name

        def scan(self, data):
            assert data.startswith(b"%PDF-")
            return {"engine_id": self.name, "status": "no_match", "risk_signal": None}

    class PEModel:
        def probe(self):
            pytest.fail("PDF has no PE model assets to verify")

        def scan(self, data):
            pytest.fail("PDF must not enter PE inference")

    scanner = StaticScanner(HashDatabase.from_records([]), GenericEngine("yara_x"),
                           GenericEngine("clamav"), ml_engine=PEModel())
    data = b"%PDF-1.7\n% inert static-scan fixture\n%%EOF\n"
    result = scanner.scan(data)
    assert result["file_format"] == "pdf"
    assert result["verdict"] == "undetermined"
    assert set(result["engines"]) == {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}
    assert result["engines"]["lightgbm"]["status"] == "not_applicable"
    assert "lightgbm" not in result["fusion"]["abstained_engines"]
    assert result["cached"] is False
    assert scanner.scan(data)["cached"] is True


def test_pdf_yara_evidence_reaches_fusion(tmp_path):
    yara = load_yara_engine(*make_rules(tmp_path))
    scanner = StaticScanner(HashDatabase.from_records([]), yara_engine=yara)
    report = scanner.scan(b"%PDF-1.7\n%AEGIS_SAFE_MARKER\n%%EOF\n")
    assert report["verdict"] == "suspicious"
    assert report["fusion"]["positive_engines"] == ["yara_x"]
    assert report["engines"]["yara_x"]["status"] == "matched"


def test_invalid_pe_generic_evidence_is_opt_in_and_never_enters_ml(tmp_path):
    class PEModel:
        def scan(self, data):
            pytest.fail("Invalid PE must not enter model inference")

    scanner = StaticScanner(HashDatabase.from_records([]), yara_engine=load_yara_engine(*make_rules(tmp_path)),
                            ml_engine=PEModel())
    data = b"MZ\nAEGIS_SAFE_MARKER\n"
    result = scanner.scan(data, scan_invalid_pe=True)
    assert result["file_format"] == "invalid_pe"
    assert result["verdict"] == "suspicious"
    assert result["fusion"]["positive_engines"] == ["yara_x"]
    assert result["engines"]["lightgbm"]["status"] == "not_applicable"
    assert result["engines"]["lightgbm"]["reason"] == "pe_validation_failed"
    assert result["engines"]["clamav"]["status"] == "unavailable"
    with pytest.raises(ValueError, match="valid PE"):
        scanner.scan(data, include_other=True)
    with pytest.raises(ValueError, match="not a supported"):
        scanner.scan(b"plain text", scan_invalid_pe=True)


@pytest.mark.parametrize("data", [b"%PDF-not-a-version", b"prefix%PDF-1.7\n", b"MZ%PDF-1.7\n"])
def test_unrecognized_input_and_invalid_pe_are_not_treated_as_pdf(data):
    with pytest.raises(ValueError):
        StaticScanner(HashDatabase.from_records([])).scan(data)


@pytest.mark.parametrize('clam_ready', [False, True])
def test_ml_probe_is_only_needed_before_reusing_a_cached_report(pe_bytes, clam_ready):
    class Engine:
        artifact_version = 'fixture-v1'
        probes = 0
        calls = 0
        ready = True

        def probe(self):
            self.probes += 1
            return self.ready

        def scan(self, data):
            self.calls += 1
            return {'engine_id': 'fixture', 'engine_version': '1', 'artifact_version': self.artifact_version,
                    'status': 'no_match', 'elapsed_ms': 0., 'evidence': [], 'risk_signal': None}

    clam, ml = Engine(), Engine()
    clam.ready = clam_ready
    scanner = StaticScanner(HashDatabase.from_records([]), yara_engine=Engine(), clamav_engine=clam, ml_engine=ml)
    assert scanner.scan(pe_bytes)['cached'] is False
    assert ml.probes == 0
    if clam_ready:
        assert scanner.scan(pe_bytes)['cached'] is True
        assert ml.probes == 1 and ml.calls == 1
        assert scanner.scan(pe_bytes + b'other')['cached'] is False
        assert ml.probes == 1 and ml.calls == 2
        ml.ready = False
        assert scanner.scan(pe_bytes)['cached'] is False
        assert ml.probes == 2 and ml.calls == 3
    else:
        assert scanner.scan(pe_bytes)['cached'] is False
        assert ml.probes == 0 and ml.calls == 2


def test_trusted_exact_hash_can_be_malicious_without_rules(pe_bytes):
    db = HashDatabase.from_records([{
        "sha256": hashlib.sha256(pe_bytes).hexdigest(),
        "source": "synthetic fixture", "verdict": "malicious",
    }])
    result = StaticScanner(db).scan(pe_bytes)
    assert result["verdict"] == "malicious"
    assert result["engines"]["sha256"]["status"] == "matched"
    assert result["engines"]["clamav"]["status"] == "unavailable"


def test_trusted_exact_benign_hash_can_be_benign_without_other_evidence(pe_bytes):
    db = HashDatabase.from_records([{"sha256": hashlib.sha256(pe_bytes).hexdigest(),
                                     "source": "synthetic fixture", "verdict": "benign"}])
    assert StaticScanner(db).scan(pe_bytes)["verdict"] == "benign"


def test_fuzzy_candidate_cannot_make_malicious_verdict(pe_bytes):
    db = HashDatabase.from_records([{
        "sha256": "a" * 64, "source": "synthetic fixture", "verdict": "malicious",
        **compute_fuzzy(pe_bytes),
    }])
    result = StaticScanner(db).scan(pe_bytes)
    assert result["engines"]["fuzzy"]["status"] == "matched"
    assert result["verdict"] == "suspicious"


def test_no_engine_evidence_and_unavailable_services_is_undetermined(pe_bytes):
    result = StaticScanner(HashDatabase.from_records([])).scan(pe_bytes)
    assert result["verdict"] == "undetermined"
    assert result["engines"]["sha256"]["elapsed_ms"] > 0
    assert result["engines"]["fuzzy"]["elapsed_ms"] > 0


def test_all_negative_engines_do_not_prove_file_benign(pe_bytes):
    class NegativeEngine:
        artifact_version = "fixture-v1"

        def scan(self, data):
            return {"engine_id": "fixture", "engine_version": "1", "artifact_version": self.artifact_version,
                    "status": "no_match", "elapsed_ms": 0.1, "evidence": [], "risk_signal": None}

    result = StaticScanner(HashDatabase.from_records([]), NegativeEngine(), NegativeEngine()).scan(pe_bytes)
    assert result["verdict"] == "undetermined"


def test_batch_deduplicates_identical_files_and_preserves_order(pe_bytes):
    scanner = StaticScanner(HashDatabase.from_records([]))
    different = pe_bytes + b"safe-difference"
    results = scanner.scan_many([pe_bytes, different, pe_bytes])
    assert [r["sha256"] for r in results] == [hashlib.sha256(x).hexdigest() for x in [pe_bytes, different, pe_bytes]]
    assert results[2]["duplicate_of"] == 0


def test_completed_scan_can_be_cached_but_unavailable_engine_is_not(pe_bytes):
    class CleanEngine:
        artifact_version = "fixture-v1"

        def __init__(self, engine_id):
            self.engine_id = engine_id
            self.calls = 0

        def scan(self, data):
            self.calls += 1
            return {"engine_id": self.engine_id, "engine_version": "fixture", "artifact_version": self.artifact_version,
                    "status": "no_match", "elapsed_ms": 0.1, "evidence": [], "risk_signal": None}

    yara = CleanEngine("yara_x")
    clam = CleanEngine("clamav")
    scanner = StaticScanner(HashDatabase.from_records([]), yara_engine=yara, clamav_engine=clam)
    assert scanner.scan(pe_bytes)["cached"] is False
    assert scanner.scan(pe_bytes)["cached"] is True
    assert yara.calls == clam.calls == 1
    assert scanner.scan(pe_bytes + b"other")["cached"] is False
    incomplete = StaticScanner(HashDatabase.from_records([]))
    assert incomplete.scan(pe_bytes)["cached"] is False
    assert incomplete.scan(pe_bytes)["cached"] is False


def test_result_cache_has_bounded_capacity(pe_bytes):
    class CleanEngine:
        artifact_version = "fixture-v1"

        def __init__(self, name):
            self.name = name
            self.calls = 0

        def scan(self, data):
            self.calls += 1
            return {"engine_id": self.name, "engine_version": "fixture", "artifact_version": self.artifact_version,
                    "status": "no_match", "elapsed_ms": 0.1, "evidence": [], "risk_signal": None}

    yara = CleanEngine("yara_x")
    clam = CleanEngine("clamav")
    scanner = StaticScanner(HashDatabase.from_records([]), yara, clam, cache_capacity=1)
    scanner.scan(pe_bytes)
    scanner.scan(pe_bytes + b"second")
    assert scanner.scan(pe_bytes)["cached"] is False
    assert yara.calls == clam.calls == 3


def test_clamav_signature_update_invalidates_cached_result(pe_bytes):
    class CleanYara:
        artifact_version = "rule-v1"

        def scan(self, data):
            return {"engine_id": "yara_x", "engine_version": "1", "artifact_version": self.artifact_version,
                    "status": "no_match", "elapsed_ms": 0.1, "evidence": [], "risk_signal": None}

    class UpdatingClam:
        artifact_version = "sig-v1"

        def __init__(self):
            self.current_version = "sig-v1"
            self.calls = 0

        def probe(self):
            self.artifact_version = self.current_version
            return True

        def scan(self, data):
            self.calls += 1
            matched = self.current_version == "sig-v2"
            return {"engine_id": "clamav", "engine_version": "1", "artifact_version": self.artifact_version,
                    "status": "matched" if matched else "no_match", "elapsed_ms": 0.1,
                    "evidence": [{"signature": "fixture"}] if matched else [],
                    "risk_signal": "suspicious" if matched else None}

    clam = UpdatingClam()
    scanner = StaticScanner(HashDatabase.from_records([]), CleanYara(), clam)
    assert scanner.scan(pe_bytes)["cached"] is False
    clam.current_version = "sig-v2"
    result = scanner.scan(pe_bytes)
    assert result["cached"] is False
    assert result["verdict"] == "suspicious"
    assert clam.calls == 2


def test_triage_starts_clamav_once_before_bundle_load(pe_bytes):
    from unittest.mock import Mock

    started = threading.Event()
    clam, ml, yara = Mock(), Mock(), Mock()
    clam.probe.return_value = True

    def scan(data):
        started.set()
        return {"status": "matched", "risk_signal": "suspicious"}

    def load():
        assert started.wait(2)
        return yara

    clam.scan.side_effect = scan
    yara.scan.return_value = {"status": "no_match", "risk_signal": None}
    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=clam,
                            ml_engine=ml, cache_capacity=0)
    scanner.worker_yara_loader = load
    report = scanner.scan(pe_bytes, defer_ml=True)
    clam.scan.assert_called_once_with(pe_bytes)
    yara.scan.assert_called_once_with(pe_bytes)
    assert report["engines"]["lightgbm"]["status"] == "skipped"
    ml.scan.assert_not_called()


def test_disposable_pe_overlaps_model_with_clamav_probe(pe_bytes):
    started = threading.Event()
    probed = threading.Event()

    class Model:
        def scan(self, data):
            started.set()
            assert probed.wait(2)
            return {"status": "no_match", "risk_signal": None}

    class Clam:
        def probe(self):
            assert started.wait(2)
            probed.set()
            return True

        def scan(self, data):
            return {"status": "no_match", "risk_signal": None}

    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=Clam(),
                            ml_engine=Model(), cache_capacity=0)
    report = scanner.scan(pe_bytes)
    assert report["engines"]["lightgbm"]["status"] == "no_match"
    assert report["engines"]["clamav"]["status"] == "no_match"
    assert not scanner.cache


def test_non_pe_worker_loads_rules_during_unavailable_probe():
    from unittest.mock import Mock

    loading = threading.Event()
    probed = threading.Event()
    clam = Mock(artifact_version="fixture", engine_version="fixture")

    def probe():
        assert loading.wait(2)
        probed.set()
        return False

    def load_rules():
        loading.set()
        assert probed.wait(2)
        return None

    clam.probe.side_effect = probe
    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=clam, cache_capacity=0)
    scanner.worker_yara_loader = load_rules
    engines = scanner.scan(b"%PDF-1.4\n%%EOF", include_other=True)["engines"]
    assert engines["clamav"]["status"] == "unavailable"
    assert engines["lightgbm"]["status"] == "not_applicable"
    clam.scan.assert_not_called()


def test_failed_clamav_probe_abstains_without_streaming_and_retries_next_scan(pe_bytes):
    class RecoveringClam:
        engine_version = "fixture"
        artifact_version = "sig-v1"
        ready = False
        calls = 0
        probes = 0

        def probe(self):
            self.probes += 1
            return self.ready

        def scan(self, data):
            self.calls += 1
            return {"engine_id": "clamav", "engine_version": self.engine_version,
                    "artifact_version": self.artifact_version, "status": "matched",
                    "elapsed_ms": 0., "evidence": [{"signature": "harmless-fixture"}],
                    "risk_signal": "suspicious"}

    clam = RecoveringClam()
    scanner = StaticScanner(HashDatabase.from_records([]), clamav_engine=clam)
    offline = scanner.scan(pe_bytes)
    assert clam.calls == 0
    assert offline["engines"]["clamav"]["status"] == "unavailable"
    assert offline["engines"]["clamav"]["risk_signal"] is None
    assert "clamav" in offline["fusion"]["abstained_engines"]
    assert offline["verdict"] == "undetermined"
    assert not offline["cached"] and not scanner.cache
    clam.ready = True
    recovered = scanner.scan(pe_bytes)
    assert recovered["engines"]["clamav"]["status"] == "matched"
    assert recovered["verdict"] == "suspicious"
    assert not recovered["cached"]
    assert clam.probes == 2 and clam.calls == 1
