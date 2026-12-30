"""Preloaded workers: one input each, same reports, and a cold start whenever one cannot be used."""
import os
import threading
import time
from pathlib import Path

import pytest

from aegisav import scan_process
from aegisav.runtime import build_scanner
from aegisav.scan_process import ProcessScanner
from aegisav.tasks import ScanStopped

pytestmark = pytest.mark.skipif(os.name != "nt", reason="standby workers are Windows only")
SAMPLE = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"


def scan(runner, data=SAMPLE, seconds=60):
    return runner.scan(data, threading.Event(), time.monotonic() + seconds)


def stable(report):
    return report["sha256"], report["verdict"], {
        name: (item["status"], item["evidence"], item["risk_signal"], item["artifact_version"])
        for name, item in report["engines"].items()}


@pytest.fixture
def engine():
    return build_scanner().yara_engine


def test_standby_matches_cold_and_is_used_once(engine):
    runner = ProcessScanner.for_static_service()
    assert runner.standby_size == 1
    cold = scan(runner)
    assert "worker_standby" not in cold and not runner.standby
    with runner.service_rules(engine):
        first = runner.standby[0].process
        warm = scan(runner)
        second = runner.standby[0].process
        assert warm["worker_standby"] is True
        assert first.poll() is not None and second.pid != first.pid
        assert stable(warm) == stable(cold)
        with pytest.raises(ValueError):
            scan(runner, b"not a supported file")
        assert runner.healthy
        last = runner.standby[0].process
    assert last.poll() is not None and not runner.standby


def test_dead_or_stale_standby_falls_back_to_cold(engine, monkeypatch):
    runner = ProcessScanner.for_static_service()
    with runner.service_rules(engine):
        runner.standby[0].process.kill()
        runner.standby[0].process.wait(5)
        assert "worker_standby" not in scan(runner)
        stale = runner.standby[0].process
        monkeypatch.setattr(scan_process, "asset_stamp", lambda: ("edited",))
        assert "worker_standby" not in scan(runner)
        assert stale.poll() is not None
        monkeypatch.setenv("AEGISAV_ML_PROFILE_TEST_ONLY", "changed")
        assert "worker_standby" not in scan(runner)


def test_cancel_and_timeout_end_a_standby_worker(engine):
    runner = ProcessScanner.for_static_service()
    with runner.service_rules(engine):
        for status in ("cancelled", "timed_out"):
            cancel, process = threading.Event(), runner.standby[0].process
            if status == "cancelled":
                cancel.set()
            with pytest.raises(ScanStopped) as stopped:
                runner.scan(SAMPLE, cancel, time.monotonic() - 1)
            assert stopped.value.status == status
            assert process.poll() is not None and runner.healthy
        assert stable(scan(runner))[1] == "undetermined"


def test_disabled_or_failing_standby(engine, monkeypatch):
    monkeypatch.setenv("AEGISAV_SCAN_STANDBY", "3")
    with pytest.raises(ValueError):
        ProcessScanner.for_static_service()
    monkeypatch.setenv("AEGISAV_SCAN_STANDBY", "0")
    runner = ProcessScanner.for_static_service()
    with runner.service_rules(engine):
        assert not runner.standby
        assert "worker_standby" not in scan(runner)


def test_asset_stamp_notices_an_edited_model(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAV_MODEL_DIR", str(tmp_path))
    model = Path(tmp_path, "a.model")
    model.write_bytes(b"one")
    before = scan_process.asset_stamp()
    model.write_bytes(b"longer")
    assert scan_process.asset_stamp() != before


def test_full_speed_request_is_accepted_and_optional(monkeypatch):
    import ctypes
    from aegisav.process_qos import request_full_speed
    assert request_full_speed() is True
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: object())
    assert request_full_speed() is False
