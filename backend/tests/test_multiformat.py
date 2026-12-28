"""All positive examples are disconnected labels, never valid scripts or documents."""
import base64
import bz2
import gzip
import io
import json
import lzma
from pathlib import Path
import threading
import time
import zipfile

import pytest

from aegisav.course_profiles import yara_dirs, profile
from aegisav.file_formats import binary_layout_hint, script_analysis
from aegisav.scan_process import ProcessScanner
from aegisav.yara_engine import load_yara_engine

ROOT = Path(__file__).resolve().parents[2]
YARA = ROOT / "rules/yara"
CASES = json.loads((Path(__file__).parent / "fixtures/multiformat_tokens.json").read_text(encoding="utf-8"))


def fixture(rid, markers, codec="utf-8"):
    prefix = b""
    if rid == "Aegis_Office_XLMAutoOpen":
        book, bof, sheet, name = [m if m in markers else "" for m in CASES[rid]]
        return (bytes.fromhex("d0cf11e0a1b11ae1").ljust(512, b"\0") + book.encode("utf-16le")
                + bytes.fromhex(sheet + name + bof))
    if rid.startswith("Aegis_DEX_"):
        body = b"\0".join(m.encode() for m in markers)
        return (b"dex\n035\0".ljust(32, b"\0") + (112+len(body)).to_bytes(4, "little")
                + (112).to_bytes(4, "little")).ljust(112, b"\0") + body
    if rid == "Aegis_JavaScript_OpaquePhpJump":
        jump = r'location.replace("https:\/\/example.invalid\/file.php?inerttoken"'
        for marker in CASES[rid]:
            if marker not in markers:
                jump = jump.replace(marker, "")
        return (" ".join(markers) + " [INERT] " + jump * 2).encode(codec)
    if rid == "Aegis_JavaScript_XorEvalLoop":
        return (" ".join(markers * 4) + r"\x41" * 12).encode(codec)
    if rid == "Aegis_JavaScript_EscapedRedirect":
        return (" ".join(markers * 3) + r"\x41" * 32 + " https://example.invalid/path.php?").encode(codec)
    if rid == "Aegis_HTML_RepeatedDecoder":
        return " [INERT] ".join(m*n for m,n in zip(CASES[rid], (2,2,6,8,2)) if m in markers).encode(codec)
    if rid == "Aegis_JavaScript_HexRequestTail":
        tail = " ".join(markers * 4 + ["parseInt(INERT(0x1)"] * 8)
        return (" " * 4096 + tail).encode(codec)
    if rid == "Aegis_JavaScript_CookieExecutableRedirect":
        return (" " * 2048 + " ".join(markers * 2 + ["inert.exe "])).encode(codec)
    if rid == "Aegis_HTML_VBScriptHexDrop":
        return (" [INERT] ".join(markers) + "</script>").encode(codec)
    if rid.startswith("Aegis_APK_"):
        body = "\0".join(markers).encode(codec)
        return b"\x03\x00\x08\x00" + (len(body) + 8).to_bytes(4, "little") + body
    if rid == "Aegis_HTML_EncodedFrameLoader":
        codes = "String.fromCharCode(" + "65," * 24
        return (" ".join(markers) + " [INERT] " + codes).encode(codec)
    if rid == "Aegis_HTML_ArithmeticEval":
        return (" ".join(markers) + " [INERT] ^ (65)" + "+x(65)" * 24).encode(codec)
    if rid == "Aegis_HTML_ArrayCoercion":
        return (" ".join(markers) + " [INERT] " + "[]+" * 36).encode(codec)
    if rid == "Aegis_HTML_EscapedLogin":
        return (" [INERT] ".join(markers * 12) + "%41" * 128).encode(codec)
    if rid == "Aegis_PDF_DeepHostOverlay":
        domain = "longlabel." * 18 + "invalid"
        link, rect, uri, image, codec = [m if m in markers else "" for m in CASES[rid]]
        return (f"%PDF-1.4\n{link} {image} {codec} {rect} [0 0 600 780] {uri} (http://{domain})").encode()
    if rid == "Aegis_PDF_DecoyBibliography":
        link, rect, uri, image, doc = [m if m in markers else "" for m in CASES[rid]]
        main = f"{link} {rect} [0 0 600 180] {uri} (https://example.invalid/?id={'a'*40})"
        refs = "".join(f"{link} {rect} [0 0 60 12] {uri} (http://ref{i}.invalid/a{doc}" for i in range(12))
        return ("%PDF-1.4\n" + image + main + refs).encode()
    if rid == "Aegis_PDF_HiddenDuplicateLink":
        zero, entry, link, pdf = [m if m in markers else "" for m in CASES[rid]]
        visible = "/Rect [10  20  150  40 ]"
        return (f"%PDF-1.4\n{link} {zero} {entry}\n{link} {visible} {entry}\n"
                + f"{link} {visible} {pdf}\n" * 10).encode(codec)
    if rid == "Aegis_JavaScript_WrittenPasswordSubmit":
        return " [INERT] ".join(markers * 2).encode(codec)
    if rid == "Aegis_JavaScript_ObfuscatedRedirect":
        return " [INERT] ".join(m * n for m, n in zip(CASES[rid], (12, 24, 1, 1, 1, 1))
                                if m in markers).encode(codec)
    if rid == "Aegis_MIME_AttachedCredentialPost":
        return "\r\n".join(markers).encode(codec)
    if rid == "Aegis_PDF_ExternalSubmit":
        action, submit, target = [m if m in markers else "" for m in CASES[rid]]
        return f"%PDF-1.4\n{action} << {submit} {target} >>".encode(codec)
    if rid == "Aegis_HTML_UnindexedCredentialPost":
        name, index, follow, sign, label = [m if m in markers else "" for m in CASES[rid]]
        return (f'<html><meta name="{name}" content="{index},{follow}">{sign} {label}'
                '<form action="https://example.invalid/" method="post">'
                '<input value="user@example.invalid"><input type="password" name="password"></form>'
                '</html>').encode(codec)
    if rid == "Aegis_HTML_CredentialPost":
        form, password, action, method, decode, redirect = [m if m in markers else "" for m in CASES[rid]]
        return (f'{form} {action}example.invalid" {method}><input {password}></form>'
                f' [INERT] {decode} [INERT] {redirect}').encode(codec)
    if "_PDF_" in rid:
        prefix = b"%PDF-1.4\n"
    elif "_RTF_" in rid:
        prefix = b"{\\rtf1"
    elif "_Office_" in rid:
        prefix = bytes.fromhex("d0cf11e0a1b11ae1") if rid.endswith("MacroProcess") else b"PK\x03\x04"
    return prefix + ("\n[INERT MARKER]\n".join(reversed(markers))).encode(codec)


@pytest.fixture(scope="module")
def engine():
    return load_yara_engine(YARA, YARA / "metadata.json", extra_dirs=yara_dirs(YARA, "multiformat"))


def matches(engine, data):
    result = engine.scan(data)
    assert result["status"] in {"matched", "no_match"}
    return {item["rule_id"] for item in result["evidence"]}


def container(payload, kind):
    if kind == "mime":
        return (b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="part"\r\n\r\n'
                b'--part\r\nContent-Disposition: attachment; filename="private.html"\r\n'
                b'Content-Transfer-Encoding: base64\r\n\r\n' + base64.encodebytes(payload) + b'\r\n--part--\r\n')
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("../private.html", payload)
    return stream.getvalue()


@pytest.mark.parametrize("kind", ["mime", "zip"])
def test_bounded_attachment_scan(engine, kind):
    rid = "Aegis_JavaScript_XorEvalLoop"
    payload = fixture(rid, CASES[rid])
    result = engine.scan(container(payload, kind))
    hit, = result["evidence"]
    assert hit["rule_id"] == rid and hit["scope"] == kind + "_member"
    assert "private" not in str(result)
    assert not matches(engine, container(b"ordinary invoice", kind))
    assert not matches(engine, container(container(payload, kind), kind))
    assert not matches(engine, container(payload.ljust(1024**2 + 1), kind))


@pytest.mark.parametrize("kind,compress", [
    ("gzip", gzip.compress), ("bzip2", bz2.compress), ("xz", lzma.compress),
])
def test_stream_member_evidence_and_limits(engine, kind, compress):
    rid = "Aegis_JavaScript_XorEvalLoop"
    payload = fixture(rid, CASES[rid])
    archive = compress(payload)
    assert binary_layout_hint(archive) == kind
    hit, = engine.scan(archive)["evidence"]
    assert (hit["rule_id"], hit["scope"], hit["member"]) == (rid, kind + "_member", kind + "#1")
    assert not matches(engine, compress(b"normal text"))
    assert not matches(engine, compress(archive))
    # A partial stream must never produce a successful inner scan.
    for invalid in (archive[:-2], archive + archive, compress(payload.ljust(1024**2 + 1))):
        result = engine.scan(invalid)
        assert result["status"] == "error" and not result["evidence"]
        assert result["reason"] == "compressed_stream_incomplete"


def test_tar_headers_are_not_one_script(engine):
    import tarfile

    rid = "Aegis_JavaScript_XorEvalLoop"
    script = fixture(rid, CASES[rid])

    def pack(*parts):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for index, data in enumerate(parts):
                info = tarfile.TarInfo("private-" + str(index))
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return stream.getvalue()

    valid = pack(b"normal", script)
    hit, = engine.scan(gzip.compress(valid))["evidence"]
    assert (hit["rule_id"], hit["member"]) == (rid, "gzip_tar#2")
    assert not matches(engine, gzip.compress(pack(script[:-48], script[-48:])))
    assert engine.scan(gzip.compress(b"!" + valid[1:]))["status"] == "error"
    assert engine.scan(gzip.compress(valid[:1024]))["status"] == "error"


def test_script_form_requires_local_evidence(engine):
    rid = "Aegis_JavaScript_WrittenPasswordSubmit"
    data = fixture(rid, CASES[rid])
    for token in (b"ajax", b"document.write"):
        assert not matches(engine, data.replace(token, token + b" " * 513))


def test_unindexed_login_requires_active_form_and_meta(engine):
    rid = "Aegis_HTML_UnindexedCredentialPost"
    data = fixture(rid, CASES[rid])
    for before, after in ((b"meta", b"span"), (b"post", b"get"), (b"@", b"_"),
                          (b"https://example.invalid/", b"/login"), (b"<input", b"<input disabled")):
        assert not matches(engine, data.replace(before, after))


def test_pdf_layout_gates(engine):
    rid = "Aegis_PDF_DecoyBibliography"
    data = fixture(rid, CASES[rid])
    short = data.replace(b"a"*40, b"abc%20" + b"b"*19).replace(b"600 180", b"600 130")
    assert not matches(engine, short)
    dense = short + b"".join(
        f"/Link /Rect [0 0 60 12] /URI (https://ref{i}.invalid/a.pdf)".encode()
        for i in range(12, 22)
    )
    dense = dense.replace(b"invalid/?", b"invalid/ref%20page?")
    assert matches(engine, dense) == {rid}
    assert not matches(engine, dense.replace(b"example.invalid", b"login@example.invalid"))
    assert not matches(engine, dense.replace(b"%20", b"%ZZ"))
    assert not matches(engine, dense.replace(b"http:", b"https:"))
    banner = dense.replace(b"600 130", b"600 180").replace(b"0 0 600 180", b"0 500 600 680")
    banner = banner.replace(b"abc%20" + b"b"*19, b"sample12345678")
    assert matches(engine, banner) == {rid}
    assert not matches(engine, banner.replace(b"500 600 680", b"0 600 180"))
    assert not matches(engine, banner.replace(b"sample12345678", b"short"))
    assert not matches(engine, banner.replace(b"sample12345678", b"abc%ZZ12345678"))
    assert not matches(engine, banner.replace(b"ref", b"ref.invalid/"))
    assert not matches(engine, data.replace(b"600 180", b"600 12"))
    assert not matches(engine, data.replace(b"example.invalid", b"ref1.invalid"))
    assert not matches(engine, data.replace(b"ref", b"ref.invalid/"))
    rid = "Aegis_PDF_DeepHostOverlay"
    data = fixture(rid, CASES[rid])
    assert not matches(engine, data.replace(b"600 780", b"60 78"))
    assert not matches(engine, data.replace(b"/URI", b"endobj /URI"))


def test_invalid_base64_does_not_hide_following_part(engine):
    rid = "Aegis_HTML_EscapedLogin"
    payload = fixture(rid, CASES[rid])
    mail = container(payload, "mime")
    broken = b"--part\r\nContent-Transfer-Encoding: base64\r\n\r\n***\r\n"
    assert matches(engine, mail.replace(b"--part\r\n", broken + b"--part\r\n")) == {rid}
    assert not matches(engine, mail.replace(b'boundary="part"', b'boundary="other"'))


def test_rar_shortcut_review_requires_valid_headers_and_both_types():
    import struct
    import zlib
    from aegisav.file_formats import rar_shortcut_bundle

    def block(kind, flags, body):
        header = struct.pack("<BHH", kind, flags, len(body) + 7) + body
        return struct.pack("<H", zlib.crc32(header) & 0xffff) + header

    def member(name):
        return block(0x74, 0x8000, bytes(19) + struct.pack("<H", len(name)) + bytes(4) + name)

    root = b"Rar!\x1a\x07\x00" + block(0x73, 0, bytes(6))
    data = root + member(b"tool.EXE") + member(b"site.url")
    assert rar_shortcut_bundle(data)
    assert not rar_shortcut_bundle(data[:-1])
    assert not rar_shortcut_bundle(root + member(b"tool.exe.txt") + member(b"site.url"))
    assert not rar_shortcut_bundle(data.replace(b"site", b"edit"))
    assert not rar_shortcut_bundle(data.replace(b"\x07\x00", b"\x07\x01", 1))


@pytest.mark.parametrize("body,expected", [
    ("/OpenAction << /S /SubmitForm /F (http://example.invalid/form) >>", True),
    ("/OpenAction 5 0 R << /F(https://example.invalid)/S/SubmitForm >>", True),
    ("/OpenAction << /S /SubmitForm >> << /F (https://example.invalid/) >>", False),
    ("/OpenAction << /S /SubmitForm /URI (https://example.invalid/) >>", False),
    ("/OpenAction << /S /SubmitForm /F (local.pdf) >>", False),
    ("/OpenAction << /S /SubmitFormExtra /F (https://example.invalid/) >>", False),
    ("/OpenActionX << /S /SubmitForm /F (https://example.invalid/) >>", False),
])
def test_pdf_external_submit_target(engine, body, expected):
    hits = matches(engine, b"%PDF-1.4\n" + body.encode())
    assert ("Aegis_PDF_ExternalSubmit" in hits) is expected


def test_mime_credential_post_requires_attachment_context(engine):
    rid = "Aegis_MIME_AttachedCredentialPost"
    data = fixture(rid, CASES[rid])
    for control in (
        data.replace(b"attachment", b"inline"),
        data.replace(b"https://example.invalid/", b"/login"),
        data.replace(b"text/html", b"text/plain"),
        data.replace(b".ajax(", b"Content-Type: text/plain\r\n.ajax("),
        data.replace(b"POST", b"GET"),
    ):
        assert rid not in matches(engine, control)


@pytest.mark.parametrize("codec", ["utf-8", "utf-16"])
def test_encoded_eval_ignores_identifier_suffix(engine, codec):
    rid = "Aegis_JavaScript_EncodedEval"
    tokens = [t.replace("eval(", "def_eval(") for t in CASES[rid]]
    assert rid not in matches(engine, fixture(rid, tokens, codec))


@pytest.mark.parametrize("codec", ["utf-8", "utf-16le"])
def test_javascript_literal_module_lookup_is_not_dynamic_eval(engine, codec):
    rid = "Aegis_JavaScript_EncodedEval"
    markers = " ".join(CASES[rid]).replace("(", "  (")
    assert rid in matches(engine, markers.encode(codec))
    lookup = markers.replace("eval  (", """eval("require") eval ('require.resolve(variable)')""")
    assert rid not in matches(engine, lookup.encode(codec))
    assert rid in matches(engine, (lookup + " eval (fixture)").encode(codec))


def test_password_bot_message_must_be_close_to_endpoint(engine):
    rid = "Aegis_HTML_PasswordBotSubmit"
    page = fixture(rid, CASES[rid])
    assert rid not in matches(engine, page.replace(b"/sendMessage", b"x"*513 + b"/sendMessage"))
    assert rid not in matches(engine, page.replace(b'password', b'text'))


def test_apk_control_combination_in_compressed_manifest(engine):
    rid = "Aegis_APK_SMSOverlayControl"
    tokens = CASES[rid]
    assert matches(engine, apk_fixture(fixture(rid, tokens, "utf-16le"))) == {rid}
    assert rid not in matches(engine, apk_fixture(fixture(rid, tokens[:3])))


def test_new_web_signals_require_repetition_and_locality(engine):
    rid = "Aegis_HTML_RepeatedDecoder"
    page = fixture(rid, CASES[rid])
    assert not matches(engine, page.replace(b"eval(", b"", 1))
    for rid in ("Aegis_JavaScript_HexRequestTail", "Aegis_JavaScript_CookieExecutableRedirect"):
        script = fixture(rid, CASES[rid])
        assert not matches(engine, script + b" " * 4096)
        assert not matches(engine, script.replace(b"parseInt(", b"", 1).replace(b".exe ", b".exec "))


def test_redirect_requires_dense_script_markers(engine):
    rid = "Aegis_JavaScript_ObfuscatedRedirect"
    data = fixture(rid, CASES[rid])
    assert rid not in matches(engine, data.replace(b"function(){return", b"", 1))
    assert rid not in matches(engine, data.replace(br"\x41", b"", 1))


def test_pdf_duplicate_requires_hidden_rect_and_same_target(engine):
    rid = "Aegis_PDF_HiddenDuplicateLink"
    data = fixture(rid, CASES[rid])
    assert rid in matches(engine, data.ljust(2**20))
    assert rid not in matches(engine, data.ljust(2**20 + 1))
    pair = data.split(b"/Subtype /Link", 3)
    short = b"/Subtype /Link".join(pair[:3]).replace(b"/Subtype", b"/Border /Subtype")
    assert matches(engine, short + b"/Image") == {rid}
    assert not matches(engine, short)
    assert not matches(engine, (short + b"/Image").replace(b"guide", b"other", 1))
    for control in (
        data.replace(b"10  20  10  20", b"10  20  15  20"),
        data.replace(b"example.invalid", b"another.invalid", 1),
        data.replace(b"/URI", b"/Text", 1),
        data.replace(b"guide.pdf", b"guide.htm", 1),
    ):
        assert rid not in matches(engine, control)


def apk_fixture(manifest, compression=zipfile.ZIP_DEFLATED, marker="classes.dex", payload=b"inert"):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=compression) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr(marker, payload)
    return stream.getvalue()


@pytest.mark.parametrize("compression", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_apk_manifest_scoped_evidence(engine, compression):
    rid = "Aegis_APK_AdminAccessibilitySMS"
    result = engine.scan(apk_fixture(fixture(rid, CASES[rid], "utf-16le"), compression))
    assert result["risk_signal"] == "suspicious"
    hit, = result["evidence"]
    assert (hit["rule_id"], hit["scope"], hit["member"]) == (rid, "apk_manifest", "AndroidManifest.xml")
    assert not matches(engine, apk_fixture(fixture(rid, CASES[rid][:-1]), compression))


def test_resource_apk_without_dex_requires_root_marker(engine):
    rid = "Aegis_APK_AdminAccessibilitySMS"
    manifest = fixture(rid, CASES[rid], "utf-16le")
    data = apk_fixture(manifest, marker="resources.arsc")
    assert binary_layout_hint(data) == "apk"
    hit, = engine.scan(data)["evidence"]
    assert (hit["rule_id"], hit["scope"]) == (rid, "apk_manifest")
    assert not matches(engine, apk_fixture(b"inert", marker="resources.arsc"))
    nested = apk_fixture(manifest, marker="assets/resources.arsc")
    assert binary_layout_hint(nested) == "zip"
    assert not matches(engine, nested)


@pytest.mark.parametrize("codec", ["utf-8", "utf-16le"])
@pytest.mark.parametrize("rid", ["Aegis_DEX_TelephonyLoader", "Aegis_DEX_SMSBroadcastLoader"])
def test_primary_dex_scan_requires_installer_context_and_reports_relative_offsets(engine, codec, rid):
    markers = ["android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.READ_PHONE_STATE",
               "android.intent.action.DOWNLOAD_COMPLETE", "android.intent.action.PACKAGE_ADDED"]
    manifest = fixture("Aegis_APK_context", markers, codec)
    dex = fixture(rid, CASES[rid])
    hit, = engine.scan(apk_fixture(manifest, payload=dex))["evidence"]
    assert (hit["scope"], hit["member"], hit["rule_id"]) == ("apk_dex", "classes.dex", rid)
    assert hit["matches"][0]["offset"] == 112
    for i in range(len(markers)):
        incomplete = fixture("Aegis_APK_context", markers[:i]+markers[i+1:], codec)
        assert not matches(engine, apk_fixture(incomplete, payload=dex))
    assert not matches(engine, apk_fixture(manifest, payload=dex[:-1]))
    assert not matches(engine, apk_fixture(manifest, marker="resources.arsc", payload=dex))
    assert engine.scan(apk_fixture(manifest, payload=b"x"*(8*1024**2+1)))["status"] == "error"
    with pytest.warns(UserWarning, match="Duplicate name"):
        duplicate = io.BytesIO(apk_fixture(manifest, payload=dex))
        with zipfile.ZipFile(duplicate, "a") as archive:
            archive.writestr("classes.dex", b"inert")
    assert engine.scan(duplicate.getvalue())["status"] == "error"


def test_apk_manifest_failure_is_not_a_negative(engine):
    oversized = apk_fixture(b"X" * (1024**2 + 1))
    damaged = apk_fixture(b"ABCDE", zipfile.ZIP_STORED).replace(b"ABCDE", b"abcde")
    with pytest.warns(UserWarning, match="Duplicate name"):
        stream = io.BytesIO(apk_fixture(b"first"))
        with zipfile.ZipFile(stream, "a") as archive:
            archive.writestr("AndroidManifest.xml", b"second")
    for invalid in (oversized, damaged, stream.getvalue()):
        assert engine.scan(invalid)["status"] == "error"


def test_vbscript_hex_drop_rejects_separate_blocks_and_short_data(engine):
    rid = "Aegis_HTML_VBScriptHexDrop"
    data = fixture(rid, CASES[rid])
    assert not matches(engine, data.replace(b".Run", b"</script><script>.Run"))
    assert not matches(engine, data.replace(b"A" * 128, b"A" * 10))
    assert not matches(engine, data.replace(b".Run", b".Runtime"))


def test_protected_telephony_requires_a_complete_permission_group(engine):
    rid = "Aegis_APK_ProtectedTelephony"
    common = CASES[rid][:-3]
    sms = ["android.permission." + name for name in ("READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW")]
    assert matches(engine, apk_fixture(fixture(rid, common + sms, "utf-16le"))) == {rid}
    for markers in (common, common[1:] + sms, common + sms[:2] + CASES[rid][-1:]):
        assert not matches(engine, apk_fixture(fixture(rid, markers)))


def test_xlm_requires_macro_sheet_and_auto_open_name(engine):
    rid = "Aegis_Office_XLMAutoOpen"
    data = fixture(rid, CASES[rid])
    _, bof, sheet, name = CASES[rid]
    for token, replacement in ((bof, bof.replace("4000", "1000")),
                               (sheet, sheet.replace("010400", "000400")),
                               (name, name[:-2] + "02")):
        assert not matches(engine, data.replace(bytes.fromhex(token), bytes.fromhex(replacement)))


def test_explicit_profile_and_no_sigma_changes(engine, monkeypatch):
    monkeypatch.delenv("AEGISAV_RULE_PROFILE", raising=False)
    assert not yara_dirs(YARA)
    assert len(engine.metadata) == 399
    assert {rid for rid in engine.metadata if rid.startswith("Aegis_")} == set(CASES)
    with pytest.raises(ValueError):
        profile("multiformat")
    previous = load_yara_engine(YARA, YARA / "metadata.json", extra_dirs=yara_dirs(YARA, "report_candidates"))
    assert len(previous.metadata) == 348
    assert not set(previous.metadata).intersection(CASES)
    assert engine.source_sha256 != previous.source_sha256


@pytest.mark.parametrize("rid", sorted(CASES))
def test_positive_and_each_missing_marker(engine, rid):
    tokens = CASES[rid]
    assert matches(engine, fixture(rid, tokens)) == {rid}
    for i in range(len(tokens)):
        assert not matches(engine, fixture(rid, tokens[:i] + tokens[i+1:]))
    if "_PDF_" in rid or "_Office_" in rid or "_RTF_" in rid or "_DEX_" in rid:
        assert not matches(engine, b"wrong" + fixture(rid, tokens))
    else:
        assert matches(engine, fixture(rid, tokens, "utf-16")) == {rid}
        for prefix in (b"MZ", b"%PDF-", b"PK\x03\x04"):
            assert rid not in matches(engine, prefix + fixture(rid, tokens))


@pytest.mark.parametrize("codec", ["utf-8", "utf-16"])
def test_shared_shell_marker_in_combined_rules(engine, codec):
    rid = "Aegis_VBScript_StreamLaunch"
    tokens = [token.swapcase() for token in CASES[rid]]
    assert matches(engine, fixture(rid, tokens, codec)) == {rid}


@pytest.mark.parametrize("codec", ["utf-8", "utf-16"])
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("space", ["", "  "])
@pytest.mark.parametrize("reverse", [False, True])
def test_credential_post_requires_same_form_attributes(engine, codec, quote, space, reverse):
    def attr(name, value):
        return f"{name}{space}={space}{quote}{value}{quote}"

    action = attr("action", "https://example.invalid")
    method = attr("method", "POST")
    fields = [method, action] if reverse else [action, method]
    form = "<form " + " ".join(fields) + ">"
    password = "<input " + attr("type", "password") + ">"
    labels = " [label] atob( [label] location.replace("
    page = form + password + "</form>" + labels
    assert matches(engine, page.encode(codec)) == {"Aegis_HTML_CredentialPost"}
    for negative in (f"<form {action}></form><form {method}>" + password + labels,
                     page.replace("type", "data-type"), page.replace("method", "data-method"),
                     page.replace("action", "data-action"), page.replace("atob(", "none")):
        assert not matches(engine, negative.encode(codec))


def test_tiny_frame_attributes_must_belong_to_one_remote_frame(engine):
    rid = "Aegis_HTML_TinyExternalFrame"
    original = fixture(rid, CASES[rid])
    for changed in (original.replace(b" width", b"></iframe><iframe width"),
                    original.replace(b"src=", b"data-src="),
                    original.replace(b"height='0'", b"height='100'"),
                    original.replace(b"http://", b"https://"),
                    original.replace(b"width=", b"data-width=")):
        assert rid not in matches(engine, changed)


def test_rtf_object_hex_is_scoped_to_package_data(engine):
    header = br"{\rtf1\object\objclass Package\objdata "
    marker = b"wscript.exe".hex().upper().encode()
    assert matches(engine, header + b"0102\r\n00" + marker + b"}") == {"Aegis_RTF_EmbeddedPackage"}
    for negative in (header + b"}" + marker, header + b"00" * 257 + marker,
                     header.replace(b"Package", b"Image") + marker, header + marker[:-2],
                     b"plain " + header + marker):
        assert not matches(engine, negative)


def test_repeated_patterns_and_size_budget(engine):
    rid = "Aegis_Python_PackedExec"
    data = fixture(rid, CASES[rid]) * 100
    item, = engine.scan(data)["evidence"]
    assert item["matches_truncated"] and len(item["matches"]) == 32
    assert not matches(engine, data.ljust(512 * 1024 + 1))


def test_python_ast_does_not_emit_literals_or_count_comments():
    source = b"import base64\n# eval('private')\ndef demo():\n    return base64.b64decode('private')\n"
    kind, signals, report = script_analysis(source)
    assert kind == "python" and signals == []
    assert report["method"] == "python_ast"
    assert (report["functions"], report["imports"], report["calls"]) == (1, 1, 1)
    assert report["features"] == [{"line": 4, "category": "decode"}]
    assert "private" not in json.dumps(report)
    assert script_analysis(b"import os\ndef broken(:\n")[0] is None
    deep = b"#!/usr/bin/python3\n" + b"1+" * 4000
    assert script_analysis(deep)[2]["method"] == "lexical"


def test_encoding_comments_and_limit():
    raw = ("@echo off\r\nREM curl ignored\r\necho 测试\r\n" + "echo curl\r\n" * 2000).encode("gbk")
    kind, _, report = script_analysis(raw)
    assert kind == "batch" and report["encoding"] == "gbk"
    assert report["truncated"] and report["bytes_inspected"] == 16384
    assert len(report["features"]) == 16
    assert report["features"][0] == {"line": 4, "category": "network"}


@pytest.mark.parametrize("root,main,expected", [("word", "document", "word_macro"),
                                                 ("xl", "workbook", "excel_macro"),
                                                 ("ppt", "presentation", "powerpoint_macro")])
def test_office_directory_only(root, main, expected):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in ("[Content_Types].xml", f"{root}/{main}.xml", f"{root}/vbaProject.bin"):
            archive.writestr(name, b"empty")
    assert binary_layout_hint(stream.getvalue()) == expected
    assert binary_layout_hint(stream.getvalue()[:-1]) is None


@pytest.mark.parametrize("macro", [False, True])
def test_binary_excel_workbook_layout(macro):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("[Content_Types].xml", b"")
        archive.writestr("xl/workbook.bin", b"")
        if macro:
            archive.writestr("xl/vbaProject.bin", b"")
    assert binary_layout_hint(stream.getvalue()) == ("excel_macro" if macro else "excel")


def test_document_signatures():
    header = bytes.fromhex("d0cf11e0a1b11ae1").ljust(28, b"\0") + b"\xfe\xff\x09\0"
    assert binary_layout_hint(header.ljust(512, b"\0")) == "ole"
    assert binary_layout_hint(header) is None
    assert binary_layout_hint(br"{\rtf1 hello}") == "rtf"


def test_isolated_worker_opt_in_and_bundle(monkeypatch, tmp_path):
    from experiments.yara_bundle import build_bundle
    monkeypatch.setenv("AEGISAV_INCLUDE_OTHER", "1")
    monkeypatch.setenv("AEGISAV_RULE_PROFILE", "multiformat")
    monkeypatch.delenv("AEGISAV_YARA_BUNDLE", raising=False)
    monkeypatch.delenv("AEGISAV_YARA_BUNDLE_SHA256", raising=False)
    worker = ProcessScanner.for_static_service()
    data = b"#!/usr/bin/env python3\nimport os\nprint('hello')"
    clean = worker.scan(data, threading.Event(), time.monotonic() + 30)
    assert clean["script_analysis"]["method"] == "python_ast"
    assert clean["verdict"] == "undetermined"
    bundle = tmp_path / "multi.bundle"
    digest = build_bundle(YARA, YARA / "metadata.json", bundle, extra_dirs=yara_dirs(YARA, "multiformat"))
    monkeypatch.setenv("AEGISAV_YARA_BUNDLE", str(bundle))
    monkeypatch.setenv("AEGISAV_YARA_BUNDLE_SHA256", digest)
    rid = "Aegis_Python_PackedExec"
    report = worker.scan(fixture(rid, CASES[rid]), threading.Event(), time.monotonic() + 30)
    assert report["engines"]["yara_x"]["evidence"][0]["rule_id"] == rid
    assert report["verdict"] == "suspicious"
    assert report["engines"]["lightgbm"]["status"] == "not_applicable"


def test_redirect_rules_across_size_guards(engine):
    rid = "Aegis_JavaScript_EscapedRedirect"
    assert matches(engine, b" " * 210000 + fixture(rid, CASES[rid])) == {rid}
    rid = "Aegis_JavaScript_OpaquePhpJump"
    jump = br'function [INERT] location.replace("https:\/\/example.invalid\/file.php?inerttoken"'
    assert not matches(engine, jump)
    assert matches(engine, b"setTimeout( [INERT] " + jump) == {rid}
    assert not matches(engine, jump.replace(b"inerttoken", b"key=ordinary") * 2)
    assert not matches(engine, jump.replace(br"\/", b"/") * 2)
