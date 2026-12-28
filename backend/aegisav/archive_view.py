"""Small interactive archive inspection, in-memory and read-only.

The course batch runtime separately streams large authorized archives. This
module never writes archive paths, follows links, executes files, or guesses
passwords. Unsupported/encrypted members are explicit coverage gaps.
"""
import gzip
import io
import stat
import tarfile
import time
import zipfile

from .file_features import archive_kind

MAX_MEMBERS = 64
MAX_DEPTH = 4
MAX_MEMBER_BYTES = 16 * 1024**2
MAX_EXPANDED_BYTES = 32 * 1024**2
MAX_RATIO = 1000
MAX_SECONDS = 30


def _safe_name(name):
    name = str(name)
    parts = name.replace("\\", "/")
    return (not parts.startswith("/") and ":" not in parts and ".." not in parts.split("/")
            and "\x00" not in parts)


def _display(name):
    return "".join(c if c.isprintable() else "?" for c in str(name))[:180]


def _bounded_read(stream, limit, expected=None):
    if expected is not None and (expected < 0 or expected > limit):
        raise ValueError("member_size_budget")
    data = stream.read(limit + 1 if expected is None else expected + 1)
    if len(data) > limit:
        raise ValueError("member_size_budget")
    if expected is not None and len(data) != expected:
        raise ValueError("member_size_mismatch")
    return data


def _zip_preflight(data, remaining):
    # Reject ZIP64/multi-disk in interactive mode before ZipFile reads the
    # directory. Check the actual number of entries, not only the EOCD count.
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("invalid_zip")
    if end + 22 + int.from_bytes(data[end+20:end+22], "little") != len(data):
        raise ValueError("invalid_zip")
    if end >= 20 and data[end-20:end-16] == b"PK\x06\x07":
        raise ValueError("zip64_not_supported")
    if data[end+4:end+8] != b"\0"*4:
        raise ValueError("multi_disk_zip_not_supported")
    declared = int.from_bytes(data[end+10:end+12], "little")
    directory_size = int.from_bytes(data[end+12:end+16], "little")
    pos = end - directory_size
    count = 0
    while pos < end:
        if pos < 0 or pos + 46 > end or data[pos:pos+4] != b"PK\x01\x02":
            raise ValueError("invalid_zip")
        count += 1
        if count > remaining:
            raise ValueError("member_count_budget")
        pos += 46 + sum(int.from_bytes(data[pos+i:pos+i+2], "little") for i in (28,30,32))
    if count != declared or pos != end:
        raise ValueError("invalid_zip")


def inspect_archive(data, scan, *, max_members=MAX_MEMBERS, max_bytes=MAX_EXPANDED_BYTES,
                    max_depth=MAX_DEPTH, max_seconds=MAX_SECONDS):
    """Return compact member evidence and explicit gaps; no extracted files."""
    kind = archive_kind(data)
    result = {"status": "not_applicable", "format": kind, "members": [], "gaps": [],
              "visited_entries": 0, "expanded_bytes": 0, "child_alert_count": 0,
              "child_review_count": 0, "policy": "interactive-bounded-v1"}
    if not kind:
        return result
    result["status"] = "complete"
    deadline = time.monotonic() + max_seconds
    budget = {"members": max_members, "bytes": max_bytes}

    def gap(path, reason):
        result["status"] = "incomplete"
        if len(result["gaps"]) < max_members + 1:
            result["gaps"].append({"path": _display(path), "reason": str(reason)[:100]})

    def admit(path):
        if time.monotonic() >= deadline:
            gap(path, "archive_time_budget")
            return False
        if budget["members"] <= 0:
            gap(path, "member_count_budget")
            return False
        budget["members"] -= 1
        result["visited_entries"] += 1
        return True

    def member(path, content, depth):
        budget["bytes"] -= len(content)
        result["expanded_bytes"] += len(content)
        try:
            report = scan(content)
            analysis = report.get("file_analysis", {})
            engines = {}
            for name, item in report.get("engines", {}).items():
                ids = []
                for raw in item.get("evidence", [])[:8]:
                    if isinstance(raw, dict):
                        raw = raw.get("rule_id") or raw.get("signature") or raw.get("sha256") or raw.get("reason") or ""
                    ids.append(_display(raw))
                engines[name] = {"status": item["status"], "evidence": ids, "reason": item.get("reason")}
            row = {"path": _display(path), "sha256": report["sha256"], "size_bytes": len(content),
                   "file_type": analysis.get("file_type", "unknown"), "verdict": report["verdict"],
                   "review_signals": analysis.get("review_signals", []), "engines": engines}
            result["members"].append(row)
            if report["verdict"] in {"malicious", "suspicious"}:
                result["child_alert_count"] += 1
            if row["review_signals"]:
                result["child_review_count"] += 1
            if (len(engines) != 5 or any(e["status"] not in {"matched", "no_match", "not_applicable"}
                                      or e.get("reason") in {"fuzzy_byte_budget", "model_input_byte_budget", "fuzzy_algorithm_error", "generic_rules_not_enabled"}
                                      for e in engines.values())):
                gap(path, "member_engine_coverage_incomplete")
        except Exception as exc:
            gap(path, "member_scan_" + type(exc).__name__)
        nested = archive_kind(content)
        if nested:
            walk(content, nested, path + "!/", depth + 1)

    def walk(content, fmt, prefix, depth):
        if depth > max_depth:
            gap(prefix, "depth_budget")
            return
        if time.monotonic() >= deadline:
            gap(prefix, "archive_time_budget")
            return
        # Per-container bound in addition to the shared byte budget.
        local = min(MAX_EXPANDED_BYTES, max(1024**2, len(content) * MAX_RATIO))
        try:
            if fmt == "zip":
                _zip_preflight(content, budget["members"])
                with zipfile.ZipFile(io.BytesIO(content)) as z:
                    for i, info in enumerate(z.infolist(), 1):
                        name = info.filename
                        path = prefix + f"{i}:" + _display(name)
                        if not admit(path):
                            return
                        if not _safe_name(name) or stat.S_ISLNK(info.external_attr >> 16):
                            gap(path, "unsafe_or_link_member")
                            continue
                        if info.is_dir():
                            continue
                        if info.flag_bits & 1:
                            gap(path, "encrypted_member")
                            continue
                        limit = min(MAX_MEMBER_BYTES, budget["bytes"], local,
                                    max(1024**2, info.compress_size * MAX_RATIO))
                        try:
                            with z.open(info) as stream:
                                raw = _bounded_read(stream, limit, info.file_size)
                        except (RuntimeError, NotImplementedError, ValueError, OSError, zipfile.BadZipFile) as exc:
                            gap(path, str(exc) if isinstance(exc, ValueError) else "zip_read_error")
                            continue
                        local -= len(raw)
                        member(path, raw, depth)
            elif fmt == "tar":
                with tarfile.open(fileobj=io.BytesIO(content), mode="r|") as tar:
                    for i, info in enumerate(tar, 1):
                        path = prefix + f"{i}:" + _display(info.name)
                        if not admit(path):
                            return
                        if not _safe_name(info.name) or (not info.isdir() and not info.isfile()):
                            gap(path, "unsafe_or_non_regular_member")
                            continue
                        if info.isdir():
                            continue
                        limit = min(MAX_MEMBER_BYTES, budget["bytes"], local)
                        if info.size > limit:
                            gap(path, "member_size_budget")
                            return
                        with tar.extractfile(info) as stream:
                            raw = _bounded_read(stream, limit, info.size)
                        local -= len(raw)
                        member(path, raw, depth)
            elif fmt == "gzip":
                path = prefix + "1:gzip_stream"
                if not admit(path):
                    return
                with gzip.GzipFile(fileobj=io.BytesIO(content)) as stream:
                    raw = _bounded_read(stream, min(MAX_MEMBER_BYTES, budget["bytes"], local))
                member(path, raw, depth)
            else:
                gap(prefix, "interactive_format_not_supported_use_course_batch")
        except (ValueError, OSError, EOFError, RuntimeError, zipfile.BadZipFile, tarfile.TarError) as exc:
            gap(prefix, str(exc) if isinstance(exc, ValueError) else "archive_parse_error")

    walk(data, kind, "", 0)
    return result
