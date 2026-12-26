import errno
import hashlib
import json
import os
import struct
from threading import Event
import zipfile

import pytest

from vm.zip64_pilot import archive_unchanged, inspect_archive, read_sample_batches, read_sample_selection, scan_sample
from vm.plan_archive import partition, plan


def test_plan_covers_all_indices_once_without_opening_members(tmp_path, monkeypatch):
    source = tmp_path/'inert.zip'
    with zipfile.ZipFile(source, 'w') as archive:
        for i in range(129):
            archive.writestr(str(i), b'inert')
        archive.writestr('empty', b'')
    monkeypatch.setattr(zipfile.ZipFile, 'open', lambda *a, **kw: pytest.fail('member read'))
    output = tmp_path/'plan'
    assert plan(source, output) == dict(entries=130, planned=129, selections=2, exclusions={'empty_member':1})
    seen = []
    for path in sorted(output.glob('selection-*.json')):
        digest, indices, sizes = read_sample_batches([path], range(130))
        assert digest == hashlib.sha256(source.read_bytes()).hexdigest()
        assert sum(sizes) == len(indices)
        seen.extend(indices)
    assert seen == list(range(129))
    assert json.loads((output/'plan.json').read_bytes())['excluded'] == {'129':'empty_member'}
    with pytest.raises(FileExistsError):
        plan(source, output)


def test_plan_respects_byte_budget_and_keeps_exclusion_reasons():
    entries = [zipfile.ZipInfo(str(i)) for i in range(19)]
    for entry in entries:
        entry.file_size = 16 * 1024**2
    entries[17].file_size += 1
    entries[18].compress_type = zipfile.ZIP_LZMA
    assert partition(entries) == ([list(range(16)), [16]], {17:'size_limit', 18:'unsupported_member'})


def test_adaptive_ml_uses_recent_pe_alerts_only():
    from vm.zip64_pilot import AdaptiveDeferral

    policy = AdaptiveDeferral()
    hit = {"engines": {"clamav": {"status": "matched"}}}
    assert not policy.should_defer(b"MZ")
    policy.observe(hit)
    for kind in ("pdf", "invalid_pe", "other"):
        policy.observe(dict(hit, file_format=kind))
    assert not policy.should_defer(b"MZ")
    policy.observe(hit)
    assert policy.should_defer(b"MZ")
    assert not policy.should_defer(b"%PDF")
    assert not policy.should_defer(b"MZ" + bytes(1024**2 - 2))
    for status in ("unavailable", "error", "no_match"):
        policy.observe({"engines": {"clamav": {"status": status}}})
    assert not policy.should_defer(b"MZ")


def test_clamav_measurement_does_not_count_unavailable_as_negative(monkeypatch):
    from unittest.mock import Mock
    from aegisav import clamav_engine
    from vm import clamav_baseline
    import io

    engine = Mock()
    engine.probe.return_value = False
    monkeypatch.setattr(clamav_baseline, "contain_worker", lambda: None)
    monkeypatch.setattr(clamav_baseline.sys, "stdin", Mock(buffer=io.BytesIO(b"inert")))
    monkeypatch.setattr(clamav_engine, "ClamAVEngine", lambda: engine)
    with pytest.raises(RuntimeError, match="missing clamd"):
        clamav_baseline.main()
    engine.scan.assert_not_called()


def test_engine_summary_keeps_yara_provenance_without_pattern_matches():
    from vm.zip64_pilot import summarize_engine
    engine = {"engine_id": "yara_x", "status": "matched", "artifact_version": "frozen",
              "engine_version": "test", "elapsed_ms": 1, "evidence": [
                  {"rule_id": "Course_Feature_Control", "rule_origin": "course",
                   "rule_kind": "sample_feature", "matches": [{"pattern": "$private", "offset": 3}]},
                  {"rule_id": "Public_Feature_Control", "rule_origin": "public",
                   "rule_kind": "upstream_feature"}]}
    result = summarize_engine(engine)
    assert result['evidence'] == [
        {"rule_id": "Course_Feature_Control", "rule_origin": "course", "rule_kind": "sample_feature"},
        {"rule_id": "Public_Feature_Control", "rule_origin": "public", "rule_kind": "upstream_feature"}]


def test_shared_bounded_scanner_preserves_clamav_only_mode(monkeypatch):
    import hashlib,time
    from threading import Event
    from types import SimpleNamespace
    from aegisav import scan_process
    from vm.zip64_pilot import bounded_scanner
    raw=b'INERT MERGE CONTROL'
    digest=hashlib.sha256(raw).hexdigest()
    report={'sha256':digest,'size_bytes':len(raw),'verdict':'undetermined','engines':{
        'clamav':{'engine_id':'clamav','status':'no_match','artifact_version':'fixture',
                  'engine_version':'fixture','elapsed_ms':1,'evidence':[]}}}
    monkeypatch.setattr(scan_process,'ProcessScanner',lambda **_:SimpleNamespace(
        healthy=True,scan=lambda *_:report))
    scanner=bounded_scanner(['trusted-worker'],1,time.monotonic()+30,Event(),True,clamav_only=True)
    result=scanner(raw,digest)
    assert result['model'] is None and set(result['engines'])=={'clamav'}


def test_shared_scanner_keeps_adaptive_policy_and_stage_timings(monkeypatch):
    import time
    from types import SimpleNamespace
    from aegisav import scan_process
    from vm.zip64_pilot import AdaptiveDeferral, bounded_scanner

    data = b'MZ INERT ADAPTIVE MERGE CONTROL'
    digest = hashlib.sha256(data).hexdigest()
    selected = []
    report = {'sha256': digest, 'size_bytes': len(data), 'verdict': 'suspicious',
              'worker_stages': {'scanner_build_ms': 2},
              'engines': {name: {'engine_id': name, 'status': status, 'artifact_version': 'fixture',
                                'engine_version': 'fixture', 'elapsed_ms': 1,
                                'feature_elapsed_ms': 3, 'inference_elapsed_ms': 4}
                          for name, status in [('clamav', 'matched'), ('lightgbm', 'no_match')]}}
    def runner(**kwargs):
        assert kwargs['command'] == ['trusted-worker', selected[-1]]
        return SimpleNamespace(healthy=True, scan=lambda *_: report)
    monkeypatch.setattr(scan_process, 'ProcessScanner', runner)
    def command(defer):
        selected.append(defer)
        return ['trusted-worker', defer]
    scan = bounded_scanner(None, 1, time.monotonic() + 30, Event(), True,
                           command_factory=command, adaptive=AdaptiveDeferral())
    rows = [scan(data, digest) for _ in range(3)]
    assert selected == [False, False, True]
    assert [row['defer_ml'] for row in rows] == selected
    assert all(row['worker_stages'] == report['worker_stages'] for row in rows)
    assert all(row['model']['feature_elapsed_ms'] == 3 and row['model']['inference_elapsed_ms'] == 4 for row in rows)


def test_batch_summary_separates_statuses_matches_and_verdicts():
    from vm.zip64_pilot import summarize_batch

    skipped = [{"status": "timed_out", "worker_seconds": 90}, {"status": "duplicate"}]
    assert summarize_batch(skipped, 90)["worker_p95_seconds"] is None
    rows = [{"status": "completed", "worker_seconds": n, "file_format": "other",
             "report": {"format_hint": "html", "verdict": "undetermined",
                        "engines": {"clamav": {"status": "unavailable"},
                                    "lightgbm": {"status": "not_applicable"}}}} for n in range(19, 0, -1)]
    rows.append({"status": "completed", "worker_seconds": 20,
                 "report": {"verdict": "benign", "engines": {"sha256": {"status": "matched"},
                                                             "clamav": {"status": "error"}}}})
    result = summarize_batch(rows + skipped, 200)
    assert result["format_verdicts"] == {"html": {"undetermined": 19}, "pe": {"benign": 1}}
    assert result["match_combinations"] == {"none": 19, "sha256": 1}
    assert result["engine_statuses"]["clamav"] == {"unavailable": 19, "error": 1}
    assert result["engine_statuses"]["lightgbm"] == {"not_applicable": 19}
    assert result["completed_per_second"] == .1
    assert (result["worker_p50_seconds"], result["worker_p95_seconds"]) == (10, 19)


def test_invalid_deflate_is_a_member_error_and_batch_continues(tmp_path):
    archive = tmp_path / "broken.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("broken", b"invalid block")
        package.writestr("next", b"valid data")
    raw = bytearray(archive.read_bytes())
    # Reserved DEFLATE block type in the first member's payload.
    raw[30 + len("broken")] |= 6
    archive.write_bytes(raw)
    with zipfile.ZipFile(archive) as package:
        rows = list(scan_sample(package, None, range(2), lambda *_: {"verdict": "undetermined"},
                                include_other=True))
    assert [row["status"] for row in rows] == ["read_error", "completed"]
    assert rows[1]["sha256"] == hashlib.sha256(b"valid data").hexdigest()


def test_sparse_pin_binds_bytes_positions_size_and_original_digest(tmp_path, monkeypatch):
    from vm.zip64_pilot import MIB, verify_archive

    path = tmp_path / "sparse"
    original = b"a" + bytes(3*MIB-1) + b"tail"
    path.write_bytes(original)
    expected = hashlib.sha256(original).hexdigest()
    with path.open('rb') as stream:
        assert verify_archive(stream, expected) == (expected, {})
        digest, proof = verify_archive(stream, expected, record=True)
    assert digest == expected
    pin = proof["sparse_pin"]
    # Simulate extent queries on platforms without SEEK_DATA, including all-hole tails.
    monkeypatch.setattr(os, "SEEK_DATA", 3, raising=False)
    def seek_data(fd, offset, how):
        assert how == os.SEEK_DATA
        data = path.read_bytes()
        position = len(data) - len(data[offset:].lstrip(b"\0"))
        if position == len(data):
            raise OSError(errno.ENXIO, "No more data")
        return position
    monkeypatch.setattr(os, "lseek", seek_data)
    with path.open('rb') as stream:
        assert verify_archive(stream, expected, pin=pin)[0] == digest
        with pytest.raises(ValueError, match="pin"):
            verify_archive(stream, "b"*64, pin=pin)
        with pytest.raises(ValueError, match="requires"):
            verify_archive(stream, None, pin=pin)
    for changed in (original[:-1], original+b"\0", original[:-4]+bytes(4), b"b"+original[1:],
                    original[:MIB]+b"x"+original[MIB+1:], bytes(MIB)+original[:1]+original[MIB+1:]):
        path.write_bytes(changed)
        with path.open('rb') as stream, pytest.raises(ValueError, match="pin"):
            verify_archive(stream, expected, pin=pin)


def test_zip64_pilot_counts_duplicate_contents_and_does_not_extract(tmp_path, monkeypatch, pe_bytes):
    archive = tmp_path / "pilot.zip"
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        output.writestr("first", pe_bytes)
        output.writestr("second", pe_bytes)
        output.writestr("data", b"harmless text")
        output.writestr("oversize", b"x" * (16 * 1024**2 + 1))
        output.writestr("unsupported", b"harmless text", compress_type=zipfile.ZIP_BZIP2)
    seen = []

    def scan(data, digest):
        seen.append(data)
        return {"verdict": "undetermined"}

    with archive.open("rb") as source:
        assert inspect_archive(source) == 5
        with zipfile.ZipFile(source) as package:
            rows = list(scan_sample(package, None, range(5), scan))
    assert [row["status"] for row in rows] == [
        "completed", "duplicate", "not_pe", "size_limit", "unsupported_member",
    ]
    assert rows[0]["sha256"] == rows[1]["sha256"]
    assert seen == [pe_bytes]
    assert list(tmp_path.iterdir()) == [archive]


def test_zip64_pilot_rejects_oversized_central_directory_before_reading_it(tmp_path):
    path = tmp_path / "invalid.zip"
    path.write_bytes(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, 32 * 1024**2, 0, 0))
    with path.open("rb") as source, pytest.raises(ValueError, match="directory"):
        inspect_archive(source)


def test_prefix_screen_keeps_complete_pe_reads_and_marks_unverified_non_pe(tmp_path, pe_bytes):
    archive = tmp_path / "prefix.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        output.writestr("text", b"harmless text" * 1000)
        output.writestr("pe", pe_bytes)
    seen = []

    def scan(data, digest):
        seen.append(data)
        return {"verdict": "undetermined"}

    with zipfile.ZipFile(archive) as package:
        screened = list(scan_sample(package, None, range(2), scan, prefix_screen=True))
        verified = list(scan_sample(package, None, range(2), scan))
    assert [r["status"] for r in screened] == ["non_pe_prefix", "completed"]
    assert [r["status"] for r in verified] == ["not_pe", "completed"]
    assert screened[1]["sha256"] == verified[1]["sha256"]
    assert seen == [pe_bytes, pe_bytes]


@pytest.mark.parametrize("prefix_screen", [False, True])
def test_pdf_intake_is_explicit_and_keeps_member_crc_checks(tmp_path, pe_bytes, prefix_screen):
    archive = tmp_path / "mixed.zip"
    pdf = b"%PDF-2.0\n% inert fixture\n%%EOF\n"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as output:
        output.writestr("wrong-extension.exe", pdf)
        output.writestr("pdf-with-broken-crc", pdf + b"!tamper")
        output.writestr("pe", pe_bytes)
        output.writestr("other.pdf", b"plain text")
    archive.write_bytes(archive.read_bytes().replace(b"!tamper", b"!tampEr"))
    seen = []

    def scan(data, digest):
        seen.append(data)
        return {"verdict": "undetermined"}

    with zipfile.ZipFile(archive) as package:
        rows = list(scan_sample(package, None, range(4), scan, prefix_screen=prefix_screen, include_pdf=True))
    assert [row["status"] for row in rows] == [
        "completed", "read_error", "completed", "unsupported_prefix" if prefix_screen else "unsupported_format",
    ]
    assert [rows[0]["file_format"], rows[2]["file_format"]] == ["pdf", "pe"]
    assert seen == [pdf, pe_bytes]


@pytest.mark.parametrize("workers", [1, 2])
def test_other_intake_checks_crc_and_deduplicates_by_content(tmp_path, workers):
    archive = tmp_path / "all-formats.zip"
    html = b"<!doctype html><title>Benign appendix</title>"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as output:
        output.writestr("appendix.html", html)
        output.writestr("duplicate", html)
        output.writestr("bad-crc.bin", b"temporary-sentinel")
        output.writestr("report.pdf", b"%PDF-1.7\n%%EOF\n")
    archive.write_bytes(archive.read_bytes().replace(b"temporary-sentinel", b"Temporary-sentinel"))
    with zipfile.ZipFile(archive) as package:
        rows = list(scan_sample(package, None, range(4), lambda data, digest: {"verdict": "undetermined"},
                                include_other=True, workers=workers))
        with pytest.raises(ValueError, match="prefix"):
            list(scan_sample(package, None, range(4), lambda *_: None, prefix_screen=True, include_other=True))
    assert [row["status"] for row in rows] == ["completed", "duplicate", "read_error", "completed"]
    assert [rows[i]["file_format"] for i in (0, 1, 3)] == ["other", "other", "pdf"]


def test_large_first_retains_order_for_ties_tail_and_budget_exclusions(tmp_path, monkeypatch):
    from vm import zip64_pilot

    path = tmp_path / "sizes.zip"
    with zipfile.ZipFile(path, "w") as package:
        for i in range(12):
            package.writestr(str(i), b"x" * min(i + 1, 11))
    with zipfile.ZipFile(path) as package:
        selected = [2, 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        order = zip64_pilot.large_first_order(package, selected)
        assert order == [10, 11, 9, 8, 7, 6, 5, 4, 2, 0, 1, 3]
        assert zip64_pilot.large_first_order(package, order) == order
        monkeypatch.setattr(zip64_pilot, "READ_BUDGET", 14)
        assert zip64_pilot.large_first_order(package, selected) == selected


def test_saved_selection_preserves_order_and_requires_explicit_archive_binding(tmp_path):
    plan = tmp_path / "selection.json"
    digest = "7" * 64
    plan.write_text(json.dumps({"archive_sha256": digest, "sample_indices": [4, 2]}), encoding="utf-8")
    assert read_sample_selection(plan, [0, 2, 4]) == (digest, [4, 2])
    for invalid_indices in ([2, 2], [3], [True], [], list(range(33))):
        plan.write_text(json.dumps({"archive_sha256": digest, "sample_indices": invalid_indices}), encoding="utf-8")
        with pytest.raises(ValueError, match="indices"):
            read_sample_selection(plan, [0, 2, 4])
    plan.write_text(json.dumps({"archive_sha256": "not-a-digest", "sample_indices": [2]}), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        read_sample_selection(plan, [0, 2, 4])


def test_combined_replay_round_trip_and_shared_limits(tmp_path):
    digest = "7" * 64
    first, second, combined = (tmp_path / name for name in ("a", "b", "both"))
    first.write_text(json.dumps({"archive_sha256": digest, "sample_indices": [36, 34]}))
    second.write_text(json.dumps({"archive_sha256": digest, "sample_indices": list(range(32))}))
    result = read_sample_batches([first, second], range(40))
    assert result == (digest, [36, 34, *range(32)], [2, 32])
    combined.write_text(json.dumps({"schema": 2, "archive_sha256": digest, "sample_indices": result[1],
                                    "batch_sizes": result[2]}))
    assert read_sample_batches([combined], range(40)) == result
    with pytest.raises(ValueError, match="indices"):
        read_sample_batches([first, combined], range(40))
    with pytest.raises(ValueError, match="selections"):
        read_sample_batches([first] * 5, range(40))
    second.write_text(json.dumps({"archive_sha256": "8" * 64, "sample_indices": [0]}))
    with pytest.raises(ValueError, match="same archive"):
        read_sample_batches([first, second], range(40))
    for bad_sizes in ([1, True], [2, 1], [0, 2], [33], [], None):
        second.write_text(json.dumps({"archive_sha256": digest, "sample_indices": [0, 1], "batch_sizes": bad_sizes}))
        with pytest.raises(ValueError, match="indices"):
            read_sample_batches([second], range(40))


def test_archive_must_remain_stable_during_the_run(tmp_path):
    path = tmp_path / "archive"
    path.write_bytes(b"test")
    with path.open("rb") as source:
        original = os.fstat(source.fileno())
        assert archive_unchanged(source, original)
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns + 10_000_000_000))
        assert not archive_unchanged(source, original)


def test_invalid_pe_evidence_remains_separate_from_valid_pe(tmp_path, pe_bytes):
    path = tmp_path / "invalid.zip"
    with zipfile.ZipFile(path, "w") as package:
        package.writestr("invalid", b"MZ")
        package.writestr("valid", pe_bytes)

    def scan(data, digest):
        return {"pe_validation": "failed"} if data == b"MZ" else {"verdict": "undetermined"}

    with zipfile.ZipFile(path) as package:
        rows = list(scan_sample(package, None, [0, 1], scan, include_other=True, workers=2))
    assert [row["file_format"] for row in rows] == ["invalid_pe", "pe"]
    assert rows[0]["report"]["pe_validation"] == "failed"


def test_parallel_mixed_order_retry_and_duplicate_after_pending(tmp_path, pe_bytes):
    path = tmp_path / "mixed.zip"
    with zipfile.ZipFile(path, "w") as package:
        for i, data in enumerate([pe_bytes, b"notes", b"notes", b"third", pe_bytes, b"notes", b""]):
            package.writestr(str(i), data)
    notes_started = Event()
    calls = []

    def scan(data, digest):
        calls.append(data)
        if data == pe_bytes and calls.count(pe_bytes) == 1:
            assert notes_started.wait(3)
        if data == b"notes":
            notes_started.set()
            if calls.count(data) == 1:
                return {"status": "timed_out"}
        return {"verdict": "undetermined"}

    with zipfile.ZipFile(path) as package:
        rows = list(scan_sample(package, None, range(7), scan, workers=2, include_other=True))
    assert [r["index"] for r in rows] == list(range(7))
    assert [r["status"] for r in rows] == [
        "completed", "timed_out", "completed", "completed", "duplicate", "duplicate", "size_limit",
    ]
    assert calls.count(pe_bytes) == 1 and calls.count(b"notes") == 2


def test_parallel_slow_first_member_allows_a_batch_of_small_reports(tmp_path):
    path = tmp_path / "slow-first.zip"
    with zipfile.ZipFile(path, "w") as package:
        for i in range(32):
            package.writestr(str(i), str(i).encode())
    last_started = Event()

    def scan(data, digest):
        if data == b"0":
            assert last_started.wait(3)
        if data == b"31":
            last_started.set()
        return {"verdict": "undetermined"}

    with zipfile.ZipFile(path) as package:
        rows = list(scan_sample(package, None, range(32), scan, workers=2, include_other=True))
    assert [r["index"] for r in rows] == list(range(32))
    assert all(r["status"] == "completed" for r in rows)


def test_parallel_reuses_free_slot_and_keeps_output_order(tmp_path):
    path = tmp_path / "ordered.zip"
    inputs = [b"MZ-first", b"second", b"third", b"second", b"MZ-last"]
    with zipfile.ZipFile(path, "w") as package:
        for i, data in enumerate(inputs):
            package.writestr(str(i), data)
    third_started = Event()
    first_done = Event()

    def scan(data, digest):
        if data == inputs[0]:
            assert third_started.wait(2)
            first_done.set()
        if data == inputs[2]:
            third_started.set()
        if data == inputs[-1]:
            assert first_done.is_set()
        return {"verdict": "undetermined"}

    with zipfile.ZipFile(path) as package:
        rows = list(scan_sample(package, None, range(5), scan, workers=2, include_other=True))
    assert [r["index"] for r in rows] == list(range(5))
    assert [r["status"] for r in rows] == ["completed"]*3 + ["duplicate", "completed"]


def test_parallel_fatal_error_stops_dispatch_before_slow_first_result(tmp_path):
    path = tmp_path / "abort.zip"
    with zipfile.ZipFile(path, "w") as package:
        for name in ("slow", "fatal", "later"):
            package.writestr(name, name)
    started, cancel = Event(), Event()
    calls = []

    def scan(data, digest):
        calls.append(data)
        if data == b"slow":
            started.set()
            assert cancel.wait(2)
        elif data == b"fatal":
            assert started.wait(2)
            raise RuntimeError("worker cleanup failed")
        return {"status": "cancelled"}

    with zipfile.ZipFile(path) as package, pytest.raises(RuntimeError, match="cleanup"):
        list(scan_sample(package, None, range(3), scan, workers=2, include_other=True, cancel=cancel))
    assert cancel.is_set() and b"later" not in calls


def test_parallel_close_cancels_and_joins_pending_worker(tmp_path):
    path = tmp_path / "cancel.zip"
    with zipfile.ZipFile(path, "w") as package:
        package.writestr("a", b"one")
        package.writestr("b", b"two")
    started, cancelled, stopped = Event(), Event(), Event()

    def scan(data, digest):
        if data == b"one":
            assert started.wait(3)
            return {"verdict": "undetermined"}
        started.set()
        assert cancelled.wait(3)
        stopped.set()
        return {"status": "cancelled"}

    with zipfile.ZipFile(path) as package:
        rows = scan_sample(package, None, [0, 1], scan, workers=2, include_other=True, cancel=cancelled)
        assert next(rows)["status"] == "completed"
        rows.close()
        assert stopped.is_set()
