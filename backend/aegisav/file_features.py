"""Bounded, read-only format identification and review-only static observations.

No script/document execution, decompression, network access, or sample-family
assertions. Raw PDF token observations are not a full PDF parser.
"""
import re
from html.parser import HTMLParser

FEATURE_VERSION = "content-review-v1"
FEATURE_BYTES = 256 * 1024
MAX_OBSERVATIONS = 24
ARCHIVE_TYPES = {"zip", "7z", "rar", "gzip", "tar"}
PDF_NAMES = {
    b"OpenAction", b"AA", b"JavaScript", b"JS", b"Launch", b"EmbeddedFile",
    b"EmbeddedFiles", b"URI", b"AcroForm", b"XFA", b"RichMedia", b"ObjStm",
    b"Encrypt", b"SubmitForm", b"GoToR"
}
PDF_TOKEN = re.compile(rb"/([A-Za-z0-9#]{1,64})(?![A-Za-z0-9#])")
PDF_HEADER = re.compile(rb"%PDF-[0-9]\.[0-9]")
HTML_HEAD = re.compile(r"^\s*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<script\b|<iframe\b)", re.I)
SCRIPT_HEAD = re.compile(r"^\s*(?:#![^\r\n]{1,200}|<\?php\b|@echo\s+off\b|param\s*\(|Option\s+Explicit\b)", re.I)
SCRIPT_TOKENS = {
    "dynamic_evaluation": re.compile(r"\b(?:eval|Invoke-Expression|ExecuteGlobal)\s*(?:\(|\s)", re.I),
    "encoded_content": re.compile(r"\b(?:FromBase64String|atob)\s*\(", re.I),
    "network_request": re.compile(r"\b(?:Invoke-WebRequest|DownloadString|XMLHTTP|fetch)\s*(?:\(|\s)", re.I),
    "process_api": re.compile(r"\b(?:Start-Process|WScript\.Shell|subprocess\.Popen)\b", re.I),
}
REMOTE_URL = re.compile(r"^https?://", re.I)


def archive_kind(data):
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if len(data) >= 512 and data[257:262] == b"ustar":
        return "tar"
    return None


def text_prefix(data):
    sample = data[:FEATURE_BYTES]
    if not sample:
        return "", "empty"
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return sample.decode("utf-16", errors="strict"), "utf-16"
        except UnicodeError:
            return None, None
    # Permit UTF-8 (with BOM) and avoid labeling arbitrary binary as text.
    if b"\0" in sample:
        return None, None
    try:
        text = sample.decode("utf-8-sig")
    except UnicodeError:
        return None, None
    if sum(not (c.isprintable() or c in "\r\n\t\f") for c in text) > max(1, len(text)//100):
        return None, None
    return text, "utf-8"


def _decode_name(raw):
    return re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), raw)


class _HTMLReview(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.external_frames = 0
        self.hidden_external_frames = 0
        self.external_form = False
        self.password_field = False
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "iframe" and REMOTE_URL.match(attrs.get("src") or ""):
            self.external_frames += 1
            style = re.sub(r"\s+", "", (attrs.get("style") or "").lower())
            if ("hidden" in attrs or "display:none" in style or "visibility:hidden" in style
                    or (attrs.get("width") == "0" and attrs.get("height") == "0")):
                self.hidden_external_frames += 1
        if tag == "form" and REMOTE_URL.match(attrs.get("action") or ""):
            self.external_form = True
        if tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.password_field = True
        if tag == "script":
            self.scripts += 1


def inspect_file(data, validate_pe=None):
    """Return bounded type/feature observations, never a malicious verdict."""
    result = {"version": FEATURE_VERSION, "file_type": "unknown_binary",
              "recognition": "unknown", "pe_valid": False, "observations": [],
              "review_signals": [], "inspected_bytes": 0, "scope": "signature_only",
              "limitations": []}
    obs = result["observations"]
    signals = result["review_signals"]
    def observe(name, **fields):
        if len(obs) < MAX_OBSERVATIONS:
            obs.append({"feature": name, **fields})

    if data.startswith(b"MZ"):
        result.update(file_type="pe_candidate", recognition="signature", scope="pe_header")
        if len(data) > 16 * 1024**2:
            result["limitations"].append("pe_validation_byte_budget")
            return result
        if validate_pe is not None:
            try:
                validate_pe(data)
            except ValueError:
                result["file_type"] = "invalid_pe"
                result["limitations"].append("invalid_or_truncated_pe")
            except Exception:
                result["limitations"].append("pe_parser_error")
            else:
                result.update(file_type="pe", recognition="validated", pe_valid=True)
        return result

    archive = archive_kind(data)
    if archive:
        result.update(file_type=archive, recognition="signature")
        result["limitations"].append("container_bytes_only_unless_members_are_walked")
        return result
    for prefix, kind in [(b"\x7fELF", "elf"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
                         (b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46", "lnk"),
                         (b"dex\n", "dex"), (b"\xca\xfe\xba\xbe", "java_class_or_macho"),
                         (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg")]:
        if data.startswith(prefix):
            result.update(file_type=kind, recognition="signature")
            result["limitations"].append("specialized_structure_not_parsed")
            return result
    header = PDF_HEADER.search(data[:1024])
    if header:
        prefix = data[:FEATURE_BYTES]
        result.update(file_type="pdf", recognition="signature",
                      scope="raw_pdf_names", inspected_bytes=len(prefix))
        names = {}
        for match in PDF_TOKEN.finditer(prefix):
            name = _decode_name(match[1])
            if name in PDF_NAMES and name not in names:
                names[name] = match.start()
                observe("pdf_" + name.decode("ascii"), offset=match.start(), offset_unit="byte")
        result["limitations"].append("raw_tokens_not_validated_objects_or_decoded_streams")
        if len(prefix) < len(data):
            result["limitations"].append("feature_window_limit")
        # Correlated candidates, not direct evidence of exploitation or phishing.
        if ({b"OpenAction", b"JavaScript", b"JS"} <= names.keys()
                or {b"AA", b"JavaScript", b"JS"} <= names.keys()):
            signals.append("PDF_ActiveAction_JavaScript")
        if b"Launch" in names and (b"OpenAction" in names or b"AA" in names):
            signals.append("PDF_ActiveAction_Launch")
        if b"EmbeddedFile" in names and b"Launch" in names:
            signals.append("PDF_EmbeddedFile_Launch")
        return result
    text, encoding = text_prefix(data)
    if text is None:
        return result
    result.update(file_type="empty" if not data else "text", recognition="heuristic",
                  encoding=encoding, scope="text_prefix", inspected_bytes=min(len(data), FEATURE_BYTES))
    if len(data) > FEATURE_BYTES:
        result["limitations"].append("feature_window_limit")
    if HTML_HEAD.match(text):
        result["file_type"] = "html"
        parser = _HTMLReview()
        try:
            parser.feed(text)
            parser.close()
        except (ValueError, AssertionError):
            result["limitations"].append("html_parser_error")
        else:
            for feature, count in (("html_external_iframe", parser.external_frames),
                                   ("html_hidden_external_iframe", parser.hidden_external_frames),
                                   ("html_script", parser.scripts)):
                if count:
                    observe(feature, count=count)
            if parser.external_form:
                observe("html_external_form")
            if parser.password_field:
                observe("html_password_field")
            if parser.hidden_external_frames:
                signals.append("HTML_HiddenExternalFrame")
            # A normal external login form alone is not a phishing rule.
        return result
    if SCRIPT_HEAD.match(text):
        result["file_type"] = "script_candidate"
    found = set()
    for name, pattern in SCRIPT_TOKENS.items():
        match = pattern.search(text)
        if match:
            found.add(name)
            observe("text_" + name, offset=match.start(), offset_unit="decoded_character")
    # Ordinary source code or administration may have these tokens. Report only
    # combinations in a script-like input, and keep the signal outside verdicts.
    if result["file_type"] == "script_candidate" and {"dynamic_evaluation", "encoded_content"} <= found:
        signals.append("Script_EncodedContent_DynamicEvaluation")
    return result
