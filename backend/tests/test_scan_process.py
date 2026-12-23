import gzip
import io
import struct
import sys
import zipfile
from pathlib import Path
import threading
import time

import pytest

from aegisav.file_formats import binary_layout_hint, html_review_signals, zip_layout_hint
from aegisav.scan_process import ProcessScanner
from aegisav.tasks import ScanStopped


def runner(code):
    return ProcessScanner(command=[sys.executable, str(Path(__file__).with_name('fixtures_scan_worker.py')), code], memory_bytes=512*1024**2)


def test_binary_layout_hints_do_not_decide_verdict(monkeypatch):
    dex = b"dex\n035\0" + bytes(24) + struct.pack("<3I", 112, 112, 0x12345678) + bytes(68)
    gz = gzip.compress(b"harmless", mtime=0)
    elf32 = b"\x7fELF\x01\x02\x01" + bytes(13) + struct.pack(">I16xH10x", 1, 52)
    elf64 = b"\x7fELF\x02\x01\x01" + bytes(13) + struct.pack("<I28xH10x", 1, 64)
    lnk = bytes.fromhex("4c000000 01140200 0000 0000 c000 000000000046") + bytes(56)
    rar4 = b"Rar!\x1a\x07\x00" + struct.pack("<2xB2xH6x", 0x73, 13)
    rar5 = b"Rar!\x1a\x07\x01\x00" + bytes(4) + b"\x03\x01\x00\x00"
    for invalid in (elf32[:40] + bytes(12), elf64[:-1], lnk[:-1] + b"x", rar4[:-1], rar5[:-1],
                    rar5[:12] + b"\x83" + rar5[13:]):
        assert binary_layout_hint(invalid) is None
    for invalid in (dex[:-1], dex + b"x", dex.replace(b"035", b"abc"), gz[:19], gz[:3] + b"\xe0" + gz[4:]):
        assert binary_layout_hint(invalid) is None
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
    scanner = ProcessScanner.for_static_service()
    for data, kind in ((dex, "dex"), (gz, "gzip"), (elf32, "elf"), (elf64, "elf"),
                       (lnk, "lnk"), (rar4, "rar"), (rar5, "rar")):
        report = scanner.scan(data, threading.Event(), time.monotonic() + 15)
        assert report["format_hint"] == kind
        assert report["verdict"] == "undetermined"
        assert report["engines"]["lightgbm"]["status"] == "not_applicable"


@pytest.mark.parametrize("kind, entries", [
    ("apk", ["META-INF/MANIFEST.MF", "AndroidManifest.xml", "classes.dex"]),
    ("jar", ["META-INF/MANIFEST.MF"]),
    ("word", ["[Content_Types].xml", "word/document.xml"]),
    ("excel", ["[Content_Types].xml", "xl/workbook.xml"]),
    ("powerpoint", ["[Content_Types].xml", "ppt/presentation.xml"]),
    ("zip", ["assets/classes.dex"]),
])
def test_archive_hint_only_reads_directory(kind, entries, monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in entries:
            archive.writestr(name, b"AndroidManifest.xml classes.dex")
        archive.comment = b"test"
    data = buf.getvalue()
    assert zip_layout_hint(data) == kind
    assert zip_layout_hint(data[:-1]) is None
    assert zip_layout_hint(data.replace(b"PK\x01\x02", b"0000")) is None
    if kind == "apk":
        monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
        runner = ProcessScanner.for_static_service()
        report = runner.scan(data, threading.Event(), time.monotonic() + 15)
        assert (report["file_format"], report["format_hint"]) == ("other", "apk")
        assert report["verdict"] == "undetermined"


def test_html_hint_without_review_or_alert():
    from aegisav.file_formats import html_document_hint
    from aegisav.hashes import HashDatabase
    from aegisav.scanner import StaticScanner

    page = b'\xef\xbb\xbf <!DOCTYPE html>\n<HTML lang="en"><head></head><body>Hello</body></HTML>'
    scanner = StaticScanner(HashDatabase.from_records([]))
    report = scanner.scan(page, include_other=True)
    assert report["format_hint"] == "html" and report["verdict"] == "undetermined"
    assert "review_signals" not in report
    for invalid in (b"<!--<html><head>-->", b"<html><header>", b"<html>\0<body>",
                    b"<html>" + b" " * 16384 + b"<body>", b"const demo = '<html><body>'"):
        assert not html_document_hint(invalid)


def test_prefilled_form_requires_one_form_and_keeps_values_private(monkeypatch):
    start = b'<FORM action="https://example.invalid/session" method=POST>'
    email = b'<input value="reader@example.invalid" type=email>'
    password = b'<input type=password>'
    data = start + email + password + b'</form>'
    assert html_review_signals(data) == ["prefilled_email_password_post_absolute_url"]
    for entity in (b"&#64;", b"&#x40;", b"&commat;"):
        assert html_review_signals(data.replace(b"@", entity)) == ["prefilled_email_password_post_absolute_url"]
    assert not html_review_signals(b"<template>" + data + b"</template>")
    assert not html_review_signals(start + email + b"<textarea>" + password + b"</textarea></form>")
    for negative in (data.replace(email, b'<input type=email>'), data.replace(b'POST', b'get'),
                     data.replace(b'https://example.invalid', b''), b'<!--' + data + b'-->',
                     start + email + b'</form>' + start + password + b'</form>',
                     b'<script>' + data + b'</script>', data + b'x' * (512 * 1024)):
        assert not html_review_signals(negative)
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
    report = ProcessScanner.for_static_service().scan(data, threading.Event(), time.monotonic() + 15)
    assert report["review_signals"] == ["prefilled_email_password_post_absolute_url"]
    assert report["format_hint"] == "html" and report["verdict"] == "undetermined"
    assert "example.invalid" not in str(report)


def test_encoded_inline_review_ignores_comments_data_and_separate_blocks():
    markers = b"eval( eval( fromCharCode( charCodeAt( "
    literal = b"'" + br"\x41" * 16 + b"'"
    content = markers + literal
    assert html_review_signals(b"<script>" + content + b"</script>") == ["encoded_inline_script_eval"]
    assert html_review_signals(b"<script>" + content.replace(br"\x41", br"\u0041") + b"</script>") == ["encoded_inline_script_eval"]
    assert not html_review_signals(b"<script>" + content.replace(br"\x41", br"\\x41") + b"</script>")
    assert not html_review_signals(b"<template><script>" + content + b"</script></template>")
    for negative in (b"<script>/*" + content + b"*/</script>",
                     b"<script>\"" + content + b"\"</script>",
                     b"<script>\"" + br'\"' * 8000 + content + b"</script>",
                     b"<script>" + markers + b"</script><script>" + literal + b"</script>",
                     b"<script type='application/json'>" + content + b"</script>",
                     b"<script src='demo.js'>" + content + b"</script>",
                     b"<!--<script>" + content + b"</script>-->"):
        assert not html_review_signals(negative)


def test_unsupported_input_is_rejected_before_loading_engine_configuration(monkeypatch):
    monkeypatch.setenv("AEGISAV_YARA_BUNDLE", "unused.bundle")
    monkeypatch.delenv("AEGISAV_YARA_BUNDLE_SHA256", raising=False)
    scanner = ProcessScanner()
    with pytest.raises(ValueError, match="not a supported PE or PDF file"):
        scanner.scan(b"unrecognized file", threading.Event(), time.monotonic() + 10)
    assert scanner.healthy and scanner.active_pid is None


def test_other_intake_worker_is_explicit_and_reports_pe_model_inapplicable(monkeypatch):
    data = b"<!doctype html><title>Benign appendix</title>"
    monkeypatch.delenv("AEGISAV_INCLUDE_OTHER", raising=False)
    default = ProcessScanner.for_static_service()
    assert not default.include_other
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
    scanner = ProcessScanner.for_static_service()
    assert scanner.include_other
    report = scanner.scan(data, threading.Event(), time.monotonic() + 15)
    assert report["file_format"] == "other"
    assert report["engines"]["lightgbm"]["status"] == "not_applicable"
    assert set(report["engines"]) == {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}
    with pytest.raises(ValueError, match="valid PE"):
        scanner.scan(b"MZtruncated", threading.Event(), time.monotonic() + 15)
    with pytest.raises(ValueError, match="not a supported PE or PDF file"):
        default.scan(data, threading.Event(), time.monotonic() + 10)
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "typo")
    with pytest.raises(ValueError, match="AEGISAV_INCLUDE_OTHER"):
        ProcessScanner.for_static_service()


def test_process_deadline_kills_owned_tree_and_releases_slot():
    scanner = runner('hang')
    started = time.monotonic()
    with pytest.raises(ScanStopped) as caught:
        scanner.scan(b'inert', threading.Event(), started+.8)
    assert caught.value.status == 'timed_out'
    assert time.monotonic()-started < 4
    assert scanner.active_pid is None
    assert runner('echo').scan(b'inert', threading.Event(), time.monotonic()+5)['verdict'] == 'undetermined'


def test_process_cancel_crash_and_report_size_limit():
    event = threading.Event()
    scanner = runner('hang')
    timer = threading.Timer(.5,event.set)
    timer.start()
    try:
        with pytest.raises(ScanStopped) as caught:
            scanner.scan(b'inert', event, time.monotonic()+5)
        assert caught.value.status == 'cancelled'
        assert scanner.active_pid is None
    finally:
        timer.join()
    with pytest.raises(RuntimeError, match='worker'):
        runner('crash').scan(b'inert',threading.Event(),time.monotonic()+5)
    with pytest.raises(RuntimeError, match='worker'):
        runner('oversized').scan(b'inert',threading.Event(),time.monotonic()+5)


def test_deadline_also_bounds_blocked_stdin_delivery():
    scanner = runner('no_read')
    started = time.monotonic()
    with pytest.raises(ScanStopped) as caught:
        scanner.scan(b'x'*1024**2,threading.Event(),started+.5)
    assert caught.value.status == 'timed_out'
    assert time.monotonic()-started < 1.5
    assert scanner.active_pid is None


def test_os_memory_quota_is_enforced():
    report = runner('allocate').scan(b'inert',threading.Event(),time.monotonic()+5)
    assert report['limited'] is True


def test_non_pe_pair_limits_order_and_dedup(monkeypatch):
    from aegisav.tasks import ScanTasks
    monkeypatch.setenv('AEGISAV_NON_PE_WORKERS','2')
    scanner = ProcessScanner.for_static_service()
    assert sum(w.memory_bytes for w in scanner.non_pe_pair) == scanner.memory_bytes
    barrier = threading.Barrier(2)
    def paired(data, cancel, deadline):
        barrier.wait(timeout=3)
        return {'pair':data.decode()}
    for worker in scanner.non_pe_pair:
        monkeypatch.setattr(worker,'scan',paired)
    monkeypatch.setattr(scanner,'scan',lambda data,*_: {'single':len(data)})
    manager = ScanTasks(None,runner=scanner)
    try:
        inputs = [b'%PDF-1.4\na',b'%PDF-1.4\nb',b'%PDF-1.4\na',b'MZ',b'x'*(1024**2+1),b'y']
        identity = manager.submit([(str(i),data) for i,data in enumerate(inputs)])['id']
        manager.executor.shutdown(wait=True)
        job = manager.get(identity)
        assert job['status']=='completed'
        assert job['files'][2]['duplicate_of']==0
        assert [r['report'] for r in job['files']]==[
            {'pair':data.decode()} if i<3 else {'single':len(data)} for i,data in enumerate(inputs)]
    finally:
        manager.close()


@pytest.mark.parametrize('cancel', [True, False])
def test_non_pe_pair_terminates_both_and_releases_reservations(cancel):
    from aegisav.tasks import ScanTasks
    scanner = runner('hang')
    scanner.non_pe_pair = (runner('hang'),runner('hang'))
    manager = ScanTasks(None,runner=scanner,file_timeout=10,task_timeout=6 if cancel else 1)
    try:
        identity = manager.submit([('one',b'%PDF-1.4\na'),('two',b'%PDF-1.4\nb')])['id']
        for _ in range(150):
            if all(w.active_pid for w in scanner.non_pe_pair):
                break
            time.sleep(.01)
        assert all(w.active_pid for w in scanner.non_pe_pair)
        if cancel:
            manager.cancel(identity)
        manager.executor.shutdown(wait=True)
        job = manager.get(identity)
        assert job['status']==('cancelled' if cancel else 'timed_out')
        assert all(row['status']==job['status'] for row in job['files'])
        assert all(w.active_pid is None and w.healthy for w in scanner.non_pe_pair)
        assert manager.pending==manager.reserved_bytes==0
    finally:
        manager.close()


def test_pair_crash_keeps_sibling_and_retries_duplicate(tmp_path):
    from aegisav.tasks import ScanTasks
    scanner = runner('echo')
    scanner.non_pe_pair = (runner('crash'),runner('echo'))
    path = tmp_path/'pair.sqlite3'
    manager = ScanTasks(None,runner=scanner,db_path=path)
    try:
        first = b'%PDF-1.4\na'
        identity = manager.submit([('a',first),('b',b'%PDF-1.4\nb'),('retry',first)])['id']
        manager.executor.shutdown(wait=True)
        job = manager.get(identity)
        assert job['status']=='completed_with_errors'
        assert [row['status'] for row in job['files']]==['error','completed','completed']
        assert all(w.active_pid is None and w.healthy for w in scanner.non_pe_pair)
    finally:
        manager.close()
    restored = ScanTasks(None,db_path=path)
    try:
        assert restored.get(identity)==job
    finally:
        restored.close()


def test_task_deadline_never_publishes_terminal_with_queued_files():
    from aegisav.tasks import ScanTasks
    manager = ScanTasks(None,runner=runner('hang'),file_timeout=5,task_timeout=.4)
    snapshots = []
    original = manager._save
    def capture(job):
        snapshots.append((job['status'],[row['status'] for row in job['files']]))
        original(job)
    manager._save = capture
    try:
        identity = manager.submit([('one',b'inert'),('two',b'inert-two')])['id']
        for _ in range(100):
            job = manager.get(identity)
            if job['status']=='timed_out':
                break
            time.sleep(.02)
        assert job['status']=='timed_out'
        assert all(row['status']=='timed_out' for row in job['files'])
        assert not any(status=='timed_out' and any(row in ('queued','running') for row in rows) for status,rows in snapshots)
        assert manager.pending==manager.reserved_bytes==0
    finally:
        manager.close()


def test_report_tempfile_failure_still_closes_windows_job(monkeypatch):
    import os
    if os.name != 'nt':
        pytest.skip('Windows Job handle allocation')
    from unittest.mock import Mock
    from aegisav import scan_process
    api = Mock()
    api.CloseHandle.return_value = True
    monkeypatch.setattr(scan_process,'create_job',lambda _: (api,123,'inert-job'))
    monkeypatch.setattr(scan_process.tempfile,'TemporaryFile',lambda: (_ for _ in ()).throw(OSError('injected')))
    with pytest.raises(OSError,match='injected'):
        runner('echo').scan(b'inert',threading.Event(),time.monotonic()+5)
    api.CloseHandle.assert_called_once_with(123)


@pytest.mark.parametrize("encoding", ["utf-16-le","utf-16-be"])
def test_static_unicode_html_keeps_original_hash_and_suppresses_disabled_fields(encoding):
    import hashlib
    from aegisav.hashes import HashDatabase
    from aegisav.scanner import StaticScanner

    scanner=StaticScanner(HashDatabase.from_records([]))
    page=('\ufeff<html><body><form method=post action="https://example.invalid/">'
          '<input type=email value="test@example.invalid"><input type=password></form></body></html>')
    data=page.encode(encoding)
    report=scanner.scan(data, include_other=True)
    assert report['sha256']==hashlib.sha256(data).hexdigest()
    assert report['format_hint']=='html' and report['verdict']=='undetermined'
    assert report['review_signals']==['prefilled_email_password_post_absolute_url']
    for kind in ('email','password'):
        disabled=page.replace('type='+kind, 'disabled type='+kind).encode(encoding)
        assert 'review_signals' not in scanner.scan(disabled,include_other=True)
