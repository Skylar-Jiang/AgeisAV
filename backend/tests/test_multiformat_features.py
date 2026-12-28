import gzip
import hashlib
import io
import tarfile
import zipfile

import pytest

from aegisav.file_features import archive_kind, inspect_file, FEATURE_BYTES
from aegisav.archive_view import inspect_archive


def zip_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as package:
        for name, data in entries:
            package.writestr(name, data)
    return out.getvalue()


def tar_bytes(name, data):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as package:
        item = tarfile.TarInfo(name)
        item.size = len(data)
        package.addfile(item, io.BytesIO(data))
    return out.getvalue()


def scan_fixture(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "verdict": "undetermined",
            "file_analysis": inspect_file(data),
            "engines": {name: {"status": "no_match", "evidence": []}
                        for name in ("sha256", "fuzzy", "yara_x", "clamav", "lightgbm")}}


@pytest.mark.parametrize("data,kind", [
    (b"hello", "text"), (b"", "empty"), (b"\x00\xff", "unknown_binary"),
    (b"%PDF-1.7\n<< /Type /Catalog >>", "pdf"),
    (b"\x7fELF", "elf"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07\x01\x00", "rar"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"<!DOCTYPE html><html></html>", "html"),
    (b"#!/bin/sh\n# harmless", "script_candidate"),
    ("@echo off\nREM harmless".encode("utf-16"), "script_candidate"),
])
def test_content_type_not_filename(data, kind):
    assert inspect_file(data)["file_type"] == kind


def test_pdf_raw_features_are_review_only():
    a = inspect_file(b"%PDF-1.7\n<< /OpenAction << /S /Java#53cript /JS () >> >>")
    assert a["review_signals"] == ["PDF_ActiveAction_JavaScript"]
    assert "raw_tokens_not_validated_objects_or_decoded_streams" in a["limitations"]
    assert not inspect_file(b"%PDF-1.7\n<< /JavaScript >>")["review_signals"]
    assert not inspect_file(b"PDF notes: /OpenAction /JavaScript /JS")["review_signals"]


def test_pdf_window_and_offset():
    a = inspect_file(b"%PDF-1.7\n/URI " + b"x" * FEATURE_BYTES)
    assert a["inspected_bytes"] == FEATURE_BYTES
    assert "feature_window_limit" in a["limitations"]
    assert a["observations"][0]["offset"] == 9


def test_legitimate_external_form_not_review_signal():
    a = inspect_file(b'<html><form action="https://example.invalid/"><input type="password"></form></html>')
    assert not a["review_signals"]
    assert {v["feature"] for v in a["observations"]} == {"html_external_form", "html_password_field"}


def test_hidden_frame_is_review_not_verdict():
    a = inspect_file(b'<html><iframe src="https://example.invalid/" hidden></iframe></html>')
    assert a["review_signals"] == ["HTML_HiddenExternalFrame"]
    assert "verdict" not in a


def test_invalid_pe_is_not_rejected():
    def reject(_):
        raise ValueError("fixture")
    a = inspect_file(b"MZbroken", reject)
    assert a["file_type"] == "invalid_pe" and not a["pe_valid"]


def test_large_pe_does_not_invoke_pe_parser():
    a = inspect_file(b"MZ" + bytes(16 * 1024**2), lambda _: pytest.fail("must skip"))
    assert "pe_validation_byte_budget" in a["limitations"]


def test_nested_zip_and_misnamed_member():
    nested = zip_bytes([("leaf.txt", b"leaf")])
    data = zip_bytes([("fake.zip", b"not archive"), ("container.bin", nested)])
    report = inspect_archive(data, scan_fixture)
    assert report["status"] == "complete"
    assert len(report["members"]) == 3
    assert {r["file_type"] for r in report["members"]} == {"zip", "text"}


def test_zip_path_and_budget():
    data = zip_bytes([("../escape", b"harmless"), ("good.txt", b"ok")])
    report = inspect_archive(data, scan_fixture)
    assert report["status"] == "incomplete"
    assert len(report["members"]) == 1
    assert report["gaps"][0]["reason"] == "unsafe_or_link_member"
    report = inspect_archive(data, scan_fixture, max_members=1)
    assert report["status"] == "incomplete"
    assert not report["members"]


def test_bad_zip_and_unavailable_archive_type():
    for content in [b"PK\x03\x04broken", b"7z\xbc\xaf\x27\x1c"]:
        assert inspect_archive(content, scan_fixture)["status"] == "incomplete"


def test_tar_gzip_member_coverage():
    tar = tar_bytes("readme.txt", b"harmless")
    assert archive_kind(tar) == "tar"
    report = inspect_archive(gzip.compress(tar), scan_fixture)
    assert report["status"] == "complete"
    assert [r["file_type"] for r in report["members"]] == ["tar", "text"]


def test_archive_size_budget_no_partial_member_scan():
    data = zip_bytes([("large.txt", b"x"*100)])
    report = inspect_archive(data, scan_fixture, max_bytes=10)
    assert report["status"] == "incomplete"
    assert not report["members"]


def test_member_failure_not_negative():
    def fail(_):
        raise RuntimeError("fixture")
    result = inspect_archive(zip_bytes([("x", b"x")]), fail)
    assert result["status"] == "incomplete" and not result["members"]


def test_archive_child_alert_is_separate():
    def hit(data):
        row = scan_fixture(data)
        row["verdict"] = "suspicious"
        return row
    result = inspect_archive(zip_bytes([("x", b"x")]), hit)
    assert result["child_alert_count"] == 1


@pytest.mark.parametrize("tokens,expected", [
    (b"/OpenAction /Launch", ["PDF_ActiveAction_Launch"]),
    (b"/EmbeddedFile /Launch", ["PDF_EmbeddedFile_Launch"]),
    (b"/Launch", []),
    (b"/EmbeddedFile", []),
])
def test_pdf_additional_candidates(tokens, expected):
    assert inspect_file(b"%PDF-1.7\n<< " + tokens + b" >>")["review_signals"] == expected


def test_visible_frame_no_combination():
    assert not inspect_file(b'<html><iframe src="https://example.invalid/"></iframe></html>')["review_signals"]


def test_inert_script_tokens_are_review_only():
    data = b"#!/bin/sh\n# documentation tokens: eval( FromBase64String(\n"
    report = inspect_file(data)
    assert report["review_signals"] == ["Script_EncodedContent_DynamicEvaluation"]
    assert not inspect_file(b"#!/bin/sh\n# eval(")["review_signals"]
