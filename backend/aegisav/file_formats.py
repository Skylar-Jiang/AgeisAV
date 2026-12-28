import ast
import codecs
import re
import struct


# A format signature for routing, independent of the filename. Full PDF parsing
# is left to the applicable scanning engines.
PDF_HEADER = re.compile(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]")


def static_format(prefix: bytes) -> str | None:
    if prefix.startswith(b"MZ"):
        return "pe"
    if PDF_HEADER.match(prefix):
        return "pdf"
    return None


def require_static_format(data: bytes, *, include_other: bool = False) -> str:
    kind = static_format(data)
    if kind is None:
        if include_other and data:
            return "other"
        raise ValueError("Input is not a supported PE or PDF file")
    return kind


def binary_layout_hint(data: bytes) -> str | None:
    """Identify common containers by structure without extracting their contents."""
    if data.startswith(b"{\\rtf1"):
        return "rtf"
    if len(data) >= 512 and data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        if data[28:30] == b"\xfe\xff" and data[30:32] in (b"\x09\x00", b"\x0c\x00"):
            return "ole"
    if len(data) >= 52 and data.startswith(b"\x7fELF") and data[4] in (1, 2) and data[5] in (1, 2):
        order = "little" if data[5] == 1 else "big"
        offset, size = (40, 52) if data[4] == 1 else (52, 64)
        if (len(data) >= size and data[6] == 1 and int.from_bytes(data[20:24], order) == 1
                and int.from_bytes(data[offset:offset+2], order) == size):
            return "elf"
    # ShellLinkHeader size, LinkCLSID and all three reserved fields.
    if (len(data) >= 76 and data.startswith(bytes.fromhex("4c000000 01140200 0000 0000 c000 000000000046"))
            and data[66:76] == bytes(10)):
        return "lnk"
    if len(data) >= 20 and data.startswith(b"Rar!\x1a\x07\x00") and data[9] == 0x73:
        if 13 <= int.from_bytes(data[12:14], "little") <= len(data) - 7:
            return "rar"
    # RAR5 main header with a single-byte size field only.
    if (len(data) >= 16 and data.startswith(b"Rar!\x1a\x07\x01\x00")
            and 3 <= data[12] < 128 and data[13] == 1 and 13 + data[12] <= len(data)):
        return "rar"
    if len(data) >= 112 and re.match(rb"dex\n[0-9]{3}\x00", data):
        if struct.unpack_from("<3I", data, 32) == (len(data), 112, 0x12345678):
            return "dex"
    return compressed_stream_hint(data) or zip_layout_hint(data)


def compressed_stream_hint(data: bytes) -> str | None:
    # Fixed header, at least two deflate bytes and trailer. No reserved flags.
    if len(data) >= 20 and data.startswith(b"\x1f\x8b\x08") and not data[3] & 0xe0:
        return "gzip"
    if (len(data) >= 14 and data.startswith(b"BZh") and 49 <= data[3] <= 57
            and data[4:10] in (b"1AY&SY", b"\x17rE8P\x90")):
        return "bzip2"
    if len(data) >= 24 and data.startswith(b"\xfd7zXZ\0\0") and data[7] in (0, 1, 4, 10):
        return "xz"
    return None


def rar_shortcut_bundle(data: bytes) -> bool:
    """Review only. Read classic RAR headers, never decompress or retain names."""
    import zlib

    if not data.startswith(b"Rar!\x1a\x07\x00"):
        return False
    pos = 7
    executable = shortcut = False
    for i in range(65):
        if pos + 7 > len(data):
            break
        crc, kind, flags, size = struct.unpack_from("<HBHH", data, pos)
        end = pos + size
        if end > len(data) or size < 7 or zlib.crc32(data[pos+2:end]) & 0xffff != crc:
            return False
        if i == 0:
            if kind != 0x73 or size < 13 or flags & 0x80:
                return False
            pos = end
            continue
        if kind != 0x74 or size < 32 or flags & 0x100:
            break
        packed = struct.unpack_from("<I", data, pos + 7)[0]
        length = struct.unpack_from("<H", data, pos + 26)[0]
        if end + packed > len(data) or length > size - 32:
            return False
        if flags & 0xe0 != 0xe0:
            name = data[pos+32:pos+32+length].split(b"\0", 1)[0].lower()
            executable |= name.endswith((b".exe", b".scr", b".com"))
            shortcut |= name.endswith(b".url")
        if executable and shortcut:
            return True
        pos = end + packed
    return False


def pdf_prominent_link(data: bytes, *, decoys=False) -> bool:
    """Review a large external click area followed by many small PDF links."""
    if len(data) > 1024**2 or not PDF_HEADER.match(data) or b"/Rect" not in data:
        return False
    from urllib.parse import urlsplit

    rects = re.finditer(rb"/Rect\s{0,16}\[([+\d.\s-]{7,120})\]", data)
    hosts = set()
    schemes = set()
    count = 0
    for count, rect in enumerate(rects, 1):
        if count > 128:
            return False
        # Don't join an unrelated rectangle to a link in the next annotation.
        tail = data[rect.end():rect.end() + 2304]
        link = re.search(rb"/URI\s{0,16}\((https?://[^()\s]{1,2048})\)", tail, re.I)
        if not link or link.start() > 256 or any(token in tail[:link.start()] for token in (b"/Rect", b"endobj", b">>")):
            return False
        try:
            x, y, u, v = map(float, rect[1].split())
            url = urlsplit(link[1].decode("ascii"))
            if not url.hostname:
                return False
        except ValueError:
            return False
        if count == 1:
            if abs(u-x) < 240 or abs(v-y) < 100 or not url.query or url.path.lower().endswith(".pdf"):
                return False
            if decoys:
                if (url.username is not None or url.fragment or len(url.path) > 128
                        or not re.fullmatch(r"[a-zA-Z0-9.-]{3,96}", url.hostname)):
                    return False
                if not re.fullmatch(r"[a-zA-Z_]{2,24}=(?:[a-zA-Z0-9+_-]|%[0-9a-fA-F]{2}){12,128}", url.query):
                    return False
                # Compact tokens require a separate banner above the entire bibliography.
                compact = len(re.sub("%..", "_", url.query.partition("=")[2])) < 20
                banner_bottom = min(y, v)
                if compact and (abs(u-x) < 300 or abs(v-y) < 150 or url.scheme != "https"):
                    return False
                # Short tokens or smaller banners require a denser, mixed-origin bibliography.
                dense = len(url.query) < 32 or abs(v-y) < 150 or "%" in url.query
                if dense and (abs(v-y) < 120 or abs(u-x) < 300):
                    return False
            target = url.hostname
        else:
            if decoys and compact and max(y, v) >= banner_bottom:
                return False
            if not 0 < abs(v-y) <= 30 or not url.path.lower().endswith(".pdf") or url.query:
                return False
            hosts.add(url.hostname)
            schemes.add(url.scheme)
    if decoys:
        if count and compact:
            return count >= 16 and len(hosts) >= 12 and len(schemes) == 2 and target not in hosts
        if count and dense:
            return count >= 20 and len(hosts) >= 12 and len(schemes) == 2 and target not in hosts
        return count >= 12 and len(hosts) >= 6 and target not in hosts
    return count >= 12 and len(hosts) >= 8 and len(schemes) == 2 and target not in hosts


def pdf_overlay(data):
    rect = re.search(rb"/Rect\s{0,16}\[([+\d.\s-]{7,120})\]", data)
    host = re.search(rb"/URI\s{0,16}\(http://([a-zA-Z0-9._-]{180,253})\)", data)
    if not rect or not host or host[1].count(b".") < 6:
        return False
    try:
        x, y, u, v = map(float, rect[1].split())
    except ValueError:
        return False
    between = data[min(rect.end(), host.end()):max(rect.start(), host.start())]
    return abs(u-x) >= 400 and abs(v-y) >= 500 and len(between) <= 512 and b"endobj" not in between


# Central directory signature and the variable field lengths at offset 28.
_ZIP_ENTRY = struct.Struct("<4s24x3H12x")


def zip_layout_hint(data: bytes) -> str | None:
    """Read bounded classic ZIP directory metadata only. Never use as a verdict."""
    if not data.startswith(b"PK\x03\x04"):
        return None
    end = data.rfind(b"PK\x05\x06", -65557)
    if end < 0 or end + 22 > len(data):
        return None
    disk, start, local, count, size, pos, comment = struct.unpack_from("<4H2IH", data, end + 4)
    if (disk or start or local != count or not 0 < count <= 16384
            or pos + size != end or end + 22 + comment != len(data)):
        return None
    names = set()
    for _ in range(count):
        if pos + _ZIP_ENTRY.size > end:
            return None
        signature, length, extra, note = _ZIP_ENTRY.unpack_from(data, pos)
        if signature != b"PK\x01\x02":
            return None
        pos += _ZIP_ENTRY.size
        if 0 < length <= 32:
            name = data[pos:pos + length]
            if name in {b"AndroidManifest.xml", b"classes.dex", b"resources.arsc", b"META-INF/MANIFEST.MF",
                        b"[Content_Types].xml", b"word/document.xml", b"xl/workbook.xml", b"xl/workbook.bin",
                        b"ppt/presentation.xml", b"word/vbaProject.bin", b"xl/vbaProject.bin", b"ppt/vbaProject.bin"}:
                names.add(name)
        pos += length + extra + note
    if pos != end:
        return None
    if b"AndroidManifest.xml" in names and (b"classes.dex" in names or b"resources.arsc" in names):
        return "apk"
    if b"[Content_Types].xml" in names:
        for marker, kind in ((b"word/document.xml", "word"), (b"xl/workbook.xml", "excel"),
                             (b"xl/workbook.bin", "excel"),
                             (b"ppt/presentation.xml", "powerpoint")):
            if marker in names:
                directory = marker.partition(b"/")[0]
                return kind + "_macro" if directory + b"/vbaProject.bin" in names else kind
    return "jar" if b"META-INF/MANIFEST.MF" in names else "zip"


def _encoded_script(text: str) -> bool:
    # Conservative lexical check, not a JavaScript interpreter. Reject ambiguous
    # comments and template literals. Only count escapes inside quoted strings.
    if len(text) > 16384 or any(mark in text for mark in ("/*", "//", "<!--", "`")):
        return False
    escapes = 0

    def mask(match):
        nonlocal escapes
        # A pair of backslashes represents a literal slash, not a character escape.
        literal = match[0].replace("\\\\", " ")
        escapes += len(re.findall(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})", literal))
        return " "

    # Consume unterminated strings through EOF to avoid retrying each escaped quote.
    code = re.sub(r"""'(?:[^'\\]|\\.)*(?:'|\\?\Z)|"(?:[^"\\]|\\.)*(?:"|\\?\Z)""", mask, text, flags=re.S)
    return (escapes >= 16 and len(re.findall(r"\beval\s*\(", code)) >= 2
            and bool(re.search(r"\bfromCharCode\s*\(", code))
            and bool(re.search(r"\bcharCodeAt\s*\(", code)))


_SCRIPT_PREFIX = 16 * 1024
_INTERPRETERS = {
    "python": "python", "python3": "python", "node": "javascript", "nodejs": "javascript",
    "pwsh": "powershell", "sh": "shell", "bash": "shell", "dash": "shell", "zsh": "shell",
}


def script_hint(data: bytes) -> tuple[str | None, list[str]]:
    kind, signals, _ = script_analysis(data)
    return kind, signals


def script_analysis(data: bytes):
    """Inspect at most 16 KiB. Never return strings, paths or argument values."""
    unknown = (None, [], None)
    prefix = data[:_SCRIPT_PREFIX]
    complete = len(prefix) == len(data)
    if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig" if prefix.startswith(codecs.BOM_UTF8) else "utf-8"
    try:
        text = codecs.getincrementaldecoder(encoding)().decode(prefix, final=complete)
    except UnicodeError:
        if encoding != "utf-8":
            return unknown
        try:
            text = codecs.getincrementaldecoder("gbk")().decode(prefix, final=complete)
            encoding = "gbk"
        except UnicodeError:
            return unknown
    if (re.search(r"[\x00-\x08\x0b\x0e-\x1f\x7f]", text) or text.lstrip().startswith("<")
            or re.search(r"(?i)<(?:html|script|body)\b", text[:4096])):
        return unknown

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    kind = None
    if text.startswith("#!"):
        line = text.partition("\n")[0]
        match = re.fullmatch(r"#!\s*/(?:usr/(?:local/)?)?bin/(?:env\s+(?:-S\s+)?)?([\w.-]+)(?:\s.*)?", line)
        kind = _INTERPRETERS.get(match[1]) if match else None
        if not kind:
            return unknown
    else:
        # Require corroborating syntax for common keywords shared with prose or other languages.
        candidates = []
        if (re.search(r"(?m)^(?:from [\w.]+ import |import [\w.]+|def \w+\()", text)
                and re.search(r"""(?m)^(?:if __name__\s*==\s*['"]__main__['"]|def \w+\([^\n)]*\)\s*:|print\(|\w+\s*=\s*\w+\.\w+\()""", text)):
            candidates.append("python")
        if (re.search(r"(?im)^[ \t]*@?echo[ \t]+off[ \t]*\r?$", text)
                and re.search(r"(?im)^[ \t]*@?(?:setlocal\b|endlocal\b|set[ \t]+[\"']?[\w.-]+=|echo[ \t]+(?!off\b)\S)", text)):
            candidates.append("batch")
        if (re.search(r"(?im)^[ \t]*(?:option[ \t]+explicit\b|dim[ \t]+\w+|set[ \t]+\w+[ \t]*=)", text)
                and re.search(r"(?im)^[ \t]*(?:wscript\.\w+|msgbox\b|set[ \t]+\w+[ \t]*=[ \t]*createobject\()", text)):
            candidates.append("vbscript")
        if (re.search(r"(?im)^[ \t]*(?:\$\w+[ \t]*=|param[ \t]*\(|\[cmdletbinding\()", text)
                and re.search(r"(?im)^[ \t]*(?:\$\w+[ \t]*=[ \t]*)?"
                              r"(?:get|set|write|out|new|invoke|import|convertto)-[a-z]+\b", text)):
            candidates.append("powershell")
        if (re.search(r"(?m)^[ \t]*(?:(?:const|let|var)[ \t]+[\w$]+[ \t]*=|function[ \t]+[\w$]+[ \t]*\()", text)
                and re.search(r"\b(?:console\.\w+|WScript\.\w+|require|ActiveXObject|String\.fromCharCode|fetch)\s*\(|=>", text)):
            candidates.append("javascript")
        if len(candidates) != 1:
            return unknown
        kind = candidates[0]
    signals = ["encoded_standalone_script_eval"] if kind == "javascript" and complete and _encoded_script(text) else []
    details = {"encoding": encoding, "bytes_inspected": len(prefix), "truncated": not complete,
               "lines_inspected": len(text.splitlines()), "method": "lexical", "features": []}
    if kind == "python" and complete:
        tree = _python_tree(text)
        if tree is not None:
            details["method"] = "python_ast"
            details["imports"] = sum(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree))
            details["functions"] = sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in ast.walk(tree))
            details["calls"] = sum(isinstance(n, ast.Call) for n in ast.walk(tree))
            details["features"] = _python_features(tree)
        elif not text.startswith("#!"):
            return unknown
    if details["method"] == "lexical":
        details["features"] = _lexical_features(text, kind)
    return kind, signals, details


def _python_tree(text):
    # Keep pathological operator chains and deep nesting away from the AST builder.
    if len(re.findall(r"[()\[\]{}+\-*/^&|%~.@:<>]|\b(?:not|if|else|lambda)\b", text)) > 256:
        return None
    try:
        return ast.parse(text)
    except (ValueError, SyntaxError, RecursionError, OverflowError):
        return None


def _python_features(tree):
    calls = {"exec": "dynamic_eval", "eval": "dynamic_eval", "b64decode": "decode",
             "urlopen": "network", "connect": "network", "Popen": "process",
             "system": "process", "spawn": "process", "write_bytes": "file_write",
             "write_text": "file_write", "SetValueEx": "registry"}
    markers = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name in calls:
                markers.add((node.lineno, calls[name]))
    return [{"line": n, "category": c} for n, c in sorted(markers)[:16]]


_TEXT_FEATURES = {
    "dynamic_eval": re.compile(r"\b(?:eval\s*\(|Invoke-Expression\b|ExecuteGlobal\b)", re.I),
    "decode": re.compile(r"\b(?:FromBase64String|atob|fromCharCode|ChrW)\s*\(|\bbase64\b", re.I),
    "network": re.compile(r"\b(?:DownloadString|XMLHTTP|Invoke-WebRequest|curl|wget|fetch)\b", re.I),
    "process": re.compile(r"\b(?:Start-Process|WScript\.Shell|powershell\.exe|cmd\.exe)\b", re.I),
    "registry": re.compile(r"\b(?:RegWrite|Set-ItemProperty|reg\s+add)\b", re.I),
    "file_write": re.compile(r"\b(?:SaveToFile|WriteAllBytes|Set-Content|Out-File)\b", re.I),
}


def _lexical_features(text, kind):
    markers = []
    comments = {"javascript": ("//", "/*"), "batch": ("rem ", "::"),
                "vbscript": ("'", "rem ")}.get(kind, ("#",))
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().lower().startswith(comments):
            continue
        for category, pattern in _TEXT_FEATURES.items():
            if pattern.search(line):
                markers.append({"line": number, "category": category})
                if len(markers) == 16:
                    return markers
    return markers


def html_view(data: bytes) -> bytes:
    """Decode only BOM-marked UTF-16 markup for review. Engines always see original bytes."""
    if len(data) <= 512 * 1024 and data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            text = data.decode("utf-16")
            if text.lstrip().startswith("<"):
                return text.encode("utf-8")
        except UnicodeError:
            pass
    return data


def html_document_hint(data: bytes) -> bool:
    """Recognize an HTML document without treating ordinary markup as a risk."""
    prefix = data[:16384].removeprefix(codecs.BOM_UTF8).lstrip()
    return (b'\0' not in prefix
            and bool(re.match(rb'(?:<!doctype\s+html\b[^>]{0,512}>\s*)?<html[\s>]', prefix, re.I))
            and bool(re.search(rb'<(?:head|body)[\s>]', prefix, re.I)))


def html_review_signals(data: bytes, *, require_robots=False) -> list[str]:
    """Inspect markup without executing scripts or retaining form values."""
    if len(data) > 512 * 1024 or b"<" not in data[:4096]:
        return []
    if not re.search(rb"<(?:html|form|script)\b", data[:4096], re.I):
        return []
    if b"\0" in data or data.count(b"<") > 4096:
        return []
    lower = data.lower()
    # HTMLParser resolves character references in attribute values.
    check_form = (b"@" in lower or b"&" in lower) and all(
        token in lower for token in (b"<form", b"password", b"http"))
    check_script = (b"\\x" in lower or b"\\u" in lower) and all(
        token in lower for token in (b"<script", b"eval", b"fromcharcode", b"charcodeat"))
    if not check_form and not check_script:
        return []
    from html.parser import HTMLParser

    class Page(HTMLParser):
        active = found = inline = encoded = restricted = False
        templates = 0
        text_only = None

        def handle_starttag(self, tag, attrs):
            if self.text_only:
                return
            if tag in ("textarea", "title"):
                self.text_only = tag
            if tag == "template":
                self.templates += 1
            if self.templates:
                return
            if require_robots and tag == "meta":
                fields = dict(attrs)
                if (fields.get("name") or "").lower() == "robots":
                    directives = re.split(r"[\s,]+", (fields.get("content") or "").lower())
                    self.restricted |= {"noindex", "nofollow"}.issubset(directives)
            if tag == "script" and check_script:
                fields = dict(attrs)
                self.inline = "src" not in fields and (fields.get("type") or "").strip().lower() in (
                    "", "module", "text/javascript", "application/javascript")
            if not check_form or tag not in ("form", "input"):
                return
            fields = {k: (v or "").strip() for k, v in attrs}
            if tag == "form":
                self.email = self.password = False
                self.active = (fields.get("method", "").lower() == "post" and
                               bool(re.match(r"https?://[^/\s?#]+", fields.get("action", ""), re.I)))
            elif self.active and "disabled" not in fields:
                kind = fields.get("type", "text").lower()
                if kind == "password":
                    self.password = True
                if kind in ("text", "email") and re.fullmatch(
                        r"[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s]{1,63}", fields.get("value", "")):
                    self.email = True

        def handle_data(self, text):
            # HTMLParser supplies an entire inline block when its closing tag arrives.
            if self.inline and not self.encoded:
                self.encoded = _encoded_script(text)

        def handle_endtag(self, tag):
            if self.text_only:
                if tag == self.text_only:
                    self.text_only = None
                return
            if self.templates:
                if tag == "template":
                    self.templates -= 1
                return
            if tag == "script":
                self.inline = False
            if tag == "form" and self.active:
                self.found |= self.email and self.password
                self.active = False

    parser = Page()
    try:
        parser.feed(data.decode("latin-1"))
        parser.close()
    except (AssertionError, ValueError):
        # Malformed declarations must not discard results from the engines.
        return []
    signals = []
    if parser.found and (not require_robots or parser.restricted):
        signals.append("prefilled_email_password_post_absolute_url")
    if parser.encoded:
        signals.append("encoded_inline_script_eval")
    return signals
