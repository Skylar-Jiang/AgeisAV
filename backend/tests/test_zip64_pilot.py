import json
import os
import struct
from threading import Event
import zipfile

import pytest

from vm.zip64_pilot import archive_unchanged, inspect_archive, read_sample_batches, read_sample_selection, scan_sample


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
