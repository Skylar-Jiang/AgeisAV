import json
import threading
import time

import pytest

from aegisav.file_formats import script_hint
from aegisav.hashes import HashDatabase
from aegisav.scan_process import ProcessScanner
from aegisav.scanner import StaticScanner
from vm.zip64_pilot import summarize_batch


@pytest.mark.parametrize("data,kind", [
    (b"@echo off\r\nsetlocal\r\necho hello\r\n", "batch"),
    (b"Option Explicit\r\nDim greeting\r\nWScript.Echo greeting", "vbscript"),
    (b"const greeting = 'hello'; console.log(greeting);", "javascript"),
    (b"var greeting = 'hello';\nWScript.Echo(greeting);", "javascript"),
    ("$msg = '中文'\r\nWrite-Output $msg".encode("utf-16"), "powershell"),
    (b"\xfe\xff" + "Param($name)\nWrite-Host $name".encode("utf-16-be"), "powershell"),
    (b"\xef\xbb\xbf#!/usr/bin/env python3\nprint('hello')", "python"),
    (b"#!/usr/bin/env -S node --version\n", "javascript"),
    (b"#!/bin/bash\r\necho hello\r\n", "shell"),
    (b"#!/usr/local/bin/pwsh\n", "powershell"),
])
def test_script_hint_uses_content_only(data, kind):
    assert script_hint(data) == (kind, [])


@pytest.mark.parametrize("data", [
    b"", b"echo off", b"Write-Output", b"Option Explicit", b"const title = 'demo';",
    b"#!/bin/bashful\n", b"#!/usr/bin/env python3.exe.txt",
    b"<html><script>\nvar a = 42; console.log(a);\n</script></html>",
    b"@echo off\nsetlocal\n\x00\x01", b"\xff\xfe\x00", b"#!/bin/sh\n\xff",
    b"@echo off\nsetlocal\nDim name\nWScript.Echo name",
    b" " * 16384 + b"\n@echo off\nsetlocal",
])
def test_ambiguous_binary_or_unsupported_text_has_no_hint(data):
    assert script_hint(data) == (None, [])


def test_script_prefix_can_end_inside_unicode_but_review_needs_complete_text():
    sample = b"#!/bin/sh\n".ljust(16383) + "好".encode()
    assert script_hint(sample) == ("shell", [])
    # Inert, non-executable token sequence for the same lexical check used by HTML.
    markers = b"#!/usr/bin/env node\neval( eval( fromCharCode( charCodeAt( "
    data = markers + b"'" + br"\x41" * 16 + b"'"
    assert script_hint(data.replace(br"\x41", br"\u0041")) == ("javascript", ["encoded_standalone_script_eval"])
    assert script_hint(data.replace(br"\x41", br"\\x41")) == ("javascript", [])
    assert script_hint(data + b"/* comment */") == ("javascript", [])
    assert script_hint(data.ljust(16385)) == ("javascript", [])
    scanner = StaticScanner(HashDatabase.from_records([]))
    report = scanner.scan(data, include_other=True)
    assert report["review_signals"] == ["encoded_standalone_script_eval"]
    assert report["verdict"] == "undetermined"
    assert report["fusion"]["positive_engines"] == []
    assert report["engines"]["lightgbm"]["status"] == "not_applicable"


def test_opt_in_script_worker_and_batch_summary(monkeypatch):
    data = "$message = 'private-example-中文'\nWrite-Output $message".encode("utf-16")
    with pytest.raises(ValueError, match="not a supported PE or PDF"):
        StaticScanner(HashDatabase.from_records([])).scan(data)
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
    worker = ProcessScanner.for_static_service()
    report = worker.scan(data, threading.Event(), time.monotonic() + 20)
    assert (report["file_format"], report["format_hint"]) == ("other", "powershell")
    assert "private-example" not in json.dumps(report)
    assert "review_signals" not in report
    assert report["engines"]["lightgbm"]["status"] == "not_applicable"
    rows = [{"status": "completed", "worker_seconds": 1, "file_format": "other", "report": report}]
    assert summarize_batch(rows, 1)["format_verdicts"] == {"powershell": {"undetermined": 1}}
