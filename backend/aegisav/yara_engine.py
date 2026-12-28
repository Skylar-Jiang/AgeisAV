import hashlib
import io
import json
import re
import time
from dataclasses import dataclass
from importlib.metadata import version
from itertools import islice
from pathlib import Path

import yara_x
from . import rule_cache


YARA_VERSION = version("yara-x")
APK_RULES = {"Aegis_APK_AdminAccessibilitySMS", "Aegis_APK_ProtectedTelephony", "Aegis_APK_SMSOverlayControl",
             "Aegis_APK_BackgroundSMSOverlay"}
DEX_RULES = {"Aegis_DEX_TelephonyLoader", "Aegis_DEX_SMSBroadcastLoader"}
REQUIRED = {"rule_id", "family", "feature_type", "description", "author", "source", "version", "confidence", "scope"}
RULE_NAME = re.compile(r"^(?:[A-Za-z][A-Za-z0-9]*)_[A-Za-z][A-Za-z0-9]*_[A-Za-z][A-Za-z0-9_]*$")
DECLARATION = re.compile(r"^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)
INFORMATIONAL_KINDS = frozenset({'analysis_helper', 'companion_artifact', 'teaching_artifact'})


@dataclass
class YaraEngine:
    rules: yara_x.Rules
    metadata: dict[str, dict]
    artifact_version: str
    timeout_seconds: int
    source_sha256: str

    def write_bundle(self, output: Path) -> str:
        payload = io.BytesIO()
        self.rules.serialize_into(payload)
        manifest = {'schema': 1, 'yara_version': YARA_VERSION, 'source_sha256': self.source_sha256}
        raw = json.dumps(manifest, sort_keys=True).encode() + b'\n' + payload.getvalue()
        if len(raw) > 8 * 1024**2:
            raise ValueError('Compiled YARA bundle size limit')
        with output.open('xb') as stream:
            stream.write(raw)
        return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _validated(scanner, data):
        from .file_formats import html_review_signals, html_view, pdf_overlay, pdf_prominent_link
        for rule in scanner.scan(data).matching_rules:
            if rule.identifier == "Aegis_PDF_DeepHostOverlay" and not pdf_overlay(data):
                continue
            if rule.identifier == "Aegis_PDF_DecoyBibliography" and not pdf_prominent_link(data, decoys=True):
                continue
            if rule.identifier == "Aegis_HTML_UnindexedCredentialPost":
                if "prefilled_email_password_post_absolute_url" not in html_review_signals(html_view(data), require_robots=True):
                    continue
            yield rule

    def _matches(self, scanner, data, *, walk_manifest):
        for rule in self._validated(scanner, data):
            yield rule, None
        if not walk_manifest or APK_RULES.isdisjoint(self.metadata):
            return
        from .file_formats import compressed_stream_hint, zip_layout_hint
        layout = compressed_stream_hint(data) or zip_layout_hint(data)
        if layout != "apk":
            for member, payload in _attachments(data, layout):
                for rule in self._validated(scanner, payload):
                    if (rule.identifier not in APK_RULES and rule.identifier not in DEX_RULES
                            and self.metadata[rule.identifier].get("rule_kind") == "static_feature"):
                        yield rule, member
            return
        for member, payload in _apk_members(data, not DEX_RULES.isdisjoint(self.metadata)):
            allowed = APK_RULES if member == "AndroidManifest.xml" else DEX_RULES
            for rule in scanner.scan(payload).matching_rules:
                if rule.identifier in allowed:
                    yield rule, member

    def scan(self, data: bytes, *, _scanner=None) -> dict:
        started = time.perf_counter()
        evidence = []
        reason = None
        try:
            # Only a single sequential container walk may reuse this private scanner.
            # Ordinary/concurrent calls each retain their own instance.
            scanner = _scanner if _scanner is not None else yara_x.Scanner(self.rules)
            scanner.set_timeout(self.timeout_seconds)
            # The explicit APK walker already scans each member separately.
            for rule, member in self._matches(scanner, data, walk_manifest=_scanner is None):
                meta = self.metadata[rule.identifier]
                positions = ({"pattern": p.identifier, "offset": m.offset, "length": m.length}
                             for p in rule.patterns for m in p.matches)
                # Repeated script tokens must not exhaust the worker's JSON budget.
                limit = 32 if meta.get("rule_kind") in ("static_feature", "analysis_helper") else None
                matches = list(islice(positions, limit + 1 if limit else None))
                evidence.append({
                    "rule_id": rule.identifier,
                    "version": self.metadata[rule.identifier]["version"],
                    "source": self.metadata[rule.identifier]["source"],
                    "rule_origin": self.metadata[rule.identifier].get("rule_origin", "public"),
                    "rule_kind": self.metadata[rule.identifier].get("rule_kind", "upstream_feature"),
                    "matches": matches[:limit],
                    **({"scope": _member_scope(member), "member": member} if member else {}),
                    **({"matches_truncated": True} if limit and len(matches) > limit else {}),
                    **({'informational': True} if self.metadata[rule.identifier].get('rule_kind')
                       in INFORMATIONAL_KINDS else {}),
                })
            status = "matched" if evidence else "no_match"
        except yara_x.TimeoutError:
            status = "timeout"
        except IncompleteStream:
            status = "error"
            reason = "compressed_stream_incomplete"
        except (yara_x.ScanError, InvalidManifest):
            status = "error"
        informational_only = bool(evidence) and all(item.get('informational') is True for item in evidence)
        return {
            "engine_id": "yara_x", "engine_version": YARA_VERSION,
            "artifact_version": self.artifact_version, "status": status,
            **({"reason": reason} if reason else {}),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
            "risk_signal": "suspicious" if evidence and not informational_only else None, "evidence": evidence,
            **({'informational_only': True} if informational_only else {}),
        }


COMPILE_POLICY = "independent-conditions-v1"
_CONDITION_TOKEN = re.compile(
    r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/|/(?:\\.|[^/\\\n])+/'
    r'|(?P<size>(?<![\w.$#@!])filesize\b)|(?P<read>(?<![\w.$#@!])u?int(?:8|16|32)(?:be)?\s*\()'
    r'|(?P<start>\bat\s+0(?:x0+)?\b(?!\s*[-+*\\%&|^.(]))', re.S)


def independent_conditions(source):
    """Stop YARA-X 1.20 from reusing one rule's header or size bound in another rule.

    Rules that contain an identical string share it internally. When the first rule is
    limited by ``filesize``, ``uint16(0)`` or ``$x at 0``, an unmet limit also hides the string from
    every later rule. Adding zero, or writing ``at 0`` as a one-value range, keeps the
    meaning and prevents that shared bound.
    """
    out, position = [], 0
    while match := _CONDITION_TOKEN.search(source, position):
        out.append(source[position:match.start()])
        position = match.end()
        if match["size"]:
            out.append("(filesize+0)")
        elif match["start"]:
            out.append("in (0..0)")
        elif match["read"]:
            depth = 1
            while depth and position < len(source):
                depth += {"(": 1, ")": -1}.get(source[position], 0)
                position += 1
            if depth:
                raise ValueError("Unbalanced integer read in rule condition")
            argument = independent_conditions(source[match.end():position - 1])
            out.append(f"({match[0]}{argument})+0)")
        else:
            out.append(match[0])
    return "".join(out) + source[position:]


class InvalidManifest(ValueError):
    pass


class IncompleteStream(ValueError):
    pass


def _stream_payload(data, layout, limit):
    """Decode one verified stream, capping output before allocation."""
    import zlib

    if layout == "gzip":
        decoder = zlib.decompressobj(31)
        decode_error = zlib.error
    elif layout == "bzip2":
        import bz2
        decoder = bz2.BZ2Decompressor()
        decode_error = OSError
    else:
        import lzma
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=32 * 1024**2)
        decode_error = lzma.LZMAError
    try:
        payload = decoder.decompress(data, limit + 1)
    except decode_error as exc:
        raise IncompleteStream from exc
    if len(payload) > limit or not decoder.eof or decoder.unused_data:
        raise IncompleteStream
    return payload


def _tar_payloads(data):
    """Walk a bounded ustar stream without resolving paths, links or extensions."""
    offset = 0
    members = []
    for index in range(1, 66):
        header = data[offset:offset+512]
        if header == bytes(512) and len(data) - offset >= 1024 and not any(data[offset:]):
            return members
        if index > 64 or header[257:262] != b"ustar":
            break
        size = header[124:136].strip(b"\0 ")
        checksum = header[148:156].strip(b"\0 ")
        if not re.fullmatch(b"[0-7]+", size) or not re.fullmatch(b"[0-7]+", checksum):
            break
        if sum(header[:148]) + 8 * 32 + sum(header[156:]) != int(checksum, 8):
            break
        start = offset + 512
        length = int(size, 8)
        offset = start + ((length + 511) // 512) * 512
        if offset > len(data) or header[156:157] not in (b"0", b"\0", b"5"):
            break
        if length and header[156:157] != b"5":
            if len(members) >= 8:
                break
            members.append((index, data[start:start+length]))
    raise IncompleteStream


def _member_scope(member):
    if member == "classes.dex":
        return "apk_dex"
    if member == "AndroidManifest.xml":
        return "apk_manifest"
    return member.split("#")[0] + "_member"


def _attachments(data, layout):
    """One level only. Never materialize a member path or expose its name."""
    limit = 1024**2
    if layout in ("gzip", "bzip2", "xz"):
        if len(data) > 8 * limit:
            raise IncompleteStream
        payload = _stream_payload(data, layout, limit)
        # Avoid combining markers from unrelated files in a compressed tarball.
        if payload[257:262] == b"ustar":
            for index, member in _tar_payloads(payload):
                yield f"{layout}_tar#{index}", member
        elif payload:
            yield f"{layout}#1", payload
        return
    if len(data) > 8 * limit:
        return
    if layout == "zip":
        import zipfile
        import zlib

        end = data.rfind(b"PK\x05\x06", -65557)
        if int.from_bytes(data[end+10:end+12], "little") > 64:
            return
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for i, entry in enumerate(archive.infolist()[:8], 1):
                    if (entry.flag_bits & 1 or entry.compress_type not in (0, 8)
                            or not 0 < entry.file_size <= limit or entry.compress_size > 2 * limit):
                        continue
                    with archive.open(entry) as stream:
                        payload = stream.read(limit + 1)
                    if len(payload) == entry.file_size:
                        yield f"zip#{i}", payload
        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, UnicodeError, zlib.error) as exc:
            raise InvalidManifest from exc
    elif not layout and b"multipart/" in data[:16384].lower():
        import base64
        import binascii

        # Only direct Base64 parts of a declared multipart message.
        header = re.split(rb"\r?\n\r?\n", data[:16384], 1)[0]
        boundary = re.search(rb'(?im)^content-type:\s*multipart/[\w.+-]+;[^\r\n]{0,512}'
                             rb'(?:\r?\n[ \t]+)?\bboundary="?([^";\s]{1,70})', header)
        if not boundary:
            return
        delimiter = rb"(?m)^--" + re.escape(boundary[1]) + rb"(--)?[ \t]*\r?$"
        start = None
        for i, marker in enumerate(re.finditer(delimiter, data)):
            if start is not None and marker.start() - start <= 2 * limit:
                part = data[start:marker.start()].lstrip(b"\r\n")
                headers = re.split(rb"\r?\n\r?\n", part, 1)
                if (len(headers) == 2 and len(headers[0]) <= 16384
                        and re.search(rb"(?im)^content-transfer-encoding:[ \t]*base64[ \t]*\r?$", headers[0])):
                    try:
                        payload = base64.b64decode(headers[1].translate(None, b" \t\r\n"), validate=True)
                    except binascii.Error:
                        payload = b""
                    if 0 < len(payload) <= limit:
                        yield f"mime#{i}", payload
            if marker[1] or i >= 8:
                break
            start = marker.end()


def _apk_members(data, inspect_dex):
    """Inspect the root manifest and at most one primary DEX, without recursion."""
    import zipfile
    import zlib

    def read(archive, name, limit):
        entries = [e for e in archive.infolist() if e.filename == name]
        if len(entries) != 1:
            raise InvalidManifest
        entry = entries[0]
        if (entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or not 0 < entry.file_size <= limit or entry.compress_size > limit + 1024**2):
            raise InvalidManifest
        with archive.open(entry) as stream:
            payload = stream.read(entry.file_size + 1)
        if len(payload) != entry.file_size:
            raise InvalidManifest
        return payload

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            manifest = read(archive, "AndroidManifest.xml", 1024**2)
            yield "AndroidManifest.xml", manifest
            if not inspect_dex or "classes.dex" not in archive.NameToInfo:
                return
            # Only pay for DEX scanning when installer and phone-state markers coexist.
            markers = ("android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.READ_PHONE_STATE",
                       "android.intent.action.DOWNLOAD_COMPLETE", "android.intent.action.PACKAGE_ADDED")
            if (manifest.startswith(b"\x03\x00\x08\x00") and int.from_bytes(manifest[4:8], "little") == len(manifest)
                    and all(m.encode() in manifest or m.encode("utf-16le") in manifest for m in markers)):
                yield "classes.dex", read(archive, "classes.dex", 8 * 1024**2)
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, UnicodeError, zlib.error) as exc:
        raise InvalidManifest from exc


def load_yara_engine(rule_dir: Path, metadata_file: Path, timeout_seconds: int = 2,
                     *, compiled_file: Path | None = None, compiled_sha256: str | None = None, extra_dirs=(),
                     include_scan_helpers: bool = False) -> YaraEngine:
    if (compiled_file is None) != (compiled_sha256 is None):
        raise ValueError("Compiled file and trusted digest must be provided together")
    # Keep standalone profile audits independent of the application's informational rules.
    helpers = rule_dir / "malware2025_2_candidates"
    if include_scan_helpers and helpers.is_dir() and helpers not in extra_dirs:
        extra_dirs = (*extra_dirs, helpers)
    files = sorted(rule_dir.glob("*.yar"))
    metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
    if not files or not isinstance(metadata, list):
        raise ValueError("Rules and metadata list are required")
    for directory in extra_dirs:
        files.extend(sorted(directory.glob("*.yar")))
        extra = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
        if not isinstance(extra, list):
            raise ValueError("Extra rule metadata must be a list")
        if include_scan_helpers and directory == helpers and any(
            not isinstance(item, dict) or item.get("rule_kind") != "analysis_helper" for item in extra
        ):
            raise ValueError("Scan helpers must be informational")
        metadata.extend(extra)
    by_id = {}
    for item in metadata:
        if not isinstance(item, dict) or not REQUIRED <= item.keys():
            raise ValueError("Rule metadata is incomplete")
        name = item["rule_id"]
        if name in by_id:
            raise ValueError(f"Duplicate rule ID: {name}")
        if len(name) > 50 or not RULE_NAME.fullmatch(name) or name.split("_")[0] != item["family"] or name.split("_")[1] != item["feature_type"]:
            raise ValueError(f"Invalid rule name: {name}")
        by_id[name] = item
    sources = [file.read_text(encoding="utf-8") for file in files]
    names = [name for source in sources for name in DECLARATION.findall(source)]
    if len(names) != len(set(names)):
        raise ValueError("Duplicate rule declaration")
    if set(names) != set(by_id):
        raise ValueError("Rule IDs and metadata do not match")
    source = "\n".join(sources)
    if extra_dirs:
        imports = sorted(set(re.findall(r'(?m)^\s*import "[^"\n]+"[ \t]*$', source)))
        source = "\n".join(imports) + "\n" + re.sub(r'(?m)^\s*import "[^"\n]+"[ \t]*$', "", source)
    digest = hashlib.sha256((COMPILE_POLICY + source + json.dumps(metadata, sort_keys=True)).encode()).hexdigest()
    if compiled_file is None:
        try:
            use_cache=rule_cache.enabled()
            key=(YARA_VERSION,digest)
            compiled=rule_cache.get(rule_cache.YARA,key) if use_cache else None
            if compiled is None:
                compiled = yara_x.compile(independent_conditions(source))
                if use_cache:rule_cache.put(rule_cache.YARA,key,compiled)
        except yara_x.CompileError as exc:
            raise ValueError(f"Invalid YARA-X syntax: {exc}") from exc
    else:
        # The digest comes from trusted deployment configuration, not the bundle.
        # Deserialize the exact verified bytes; never reopen the path afterwards.
        with Path(compiled_file).open('rb') as stream:
            raw = stream.read(8 * 1024**2 + 1)
        if len(raw) > 8 * 1024**2:
            raise ValueError('Compiled YARA bundle size limit')
        if hashlib.sha256(raw).hexdigest() != compiled_sha256:
            raise ValueError('Compiled YARA bundle digest mismatch')
        try:
            header, payload = raw.split(b'\n', 1)
            manifest = json.loads(header)
            if manifest['schema'] != 1 or manifest['yara_version'] != YARA_VERSION:
                raise ValueError('Compiled YARA bundle version mismatch')
            if manifest['source_sha256'] != digest:
                raise ValueError('Compiled YARA bundle source mismatch')
            compiled = yara_x.Rules.deserialize_from(io.BytesIO(payload))
        except (KeyError, TypeError, yara_x.CompileError) as exc:
            raise ValueError('Invalid compiled YARA bundle') from exc
    return YaraEngine(compiled, by_id, digest[:16], timeout_seconds, digest)
