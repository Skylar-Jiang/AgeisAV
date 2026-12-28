"""Guest-only, serial, read-only scan of course ZIP members."""

import ctypes as c
import hashlib
import json
import os
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time

from aegisav.file_features import archive_kind, FEATURE_VERSION
from aegisav.course_scanner import build_course_scanner, SCAN_POLICY_VERSION, engine_result, review_flags

ARCHIVES = {"Malware2023.zip", "Malware2024.zip", "Malware2025_1.zip", "Malware2025_2.zip"}
MAX_MEMBER = 64 * 1024**2
MAX_PE = 16 * 1024**2
COMPLETE_RESULTS = {"matched", "no_match", "not_applicable"}
ENGINE_NAMES = {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}
MAX_NESTED_BYTES = 512 * 1024**2
MAX_NESTED_MEMBERS = 20_000
MAX_DEPTH = 8
MAX_WORKERS = 4
MAX_PENDING_BYTES = 128 * 1024**2
MAX_MEMBER_SECONDS = 60
NESTED_EXPANSION_RATIO = 1000
GAP_STATES = {"archive_error", "member_read_error", "skipped_non_regular",
              "skipped_size_limit", "skipped_nested_budget", "skipped_nested_depth",
              "skipped_unsafe_path", "skipped_unsupported_archive"}



def complete(engine):
    return (engine.get("status") in COMPLETE_RESULTS and not engine.get("algorithm_errors")
            and engine.get("reason") not in {"fuzzy_byte_budget", "model_input_byte_budget",
                                            "generic_rules_not_enabled"})


def index_completed_rows(rows, destination, profile_id, names=ENGINE_NAMES):
    """Reuse only complete, version-identical leaf records; old schemas fail closed."""
    def entries():
        for line in rows:
            if not line.endswith(b"\n"):
                break
            row = json.loads(line)
            if (row.get("status") != "member_processed" or row.get("profile_id") != profile_id
                    or row.get("record_role") != "leaf"):
                continue
            engines = row.get("engines", {})
            if set(engines) != names or any(not complete(e) or "risk_signal" not in e for e in engines.values()):
                continue
            flags = row.get("feature_review", {})
            if set(flags) != set(review_flags({})) or not all(type(v) is bool for v in flags.values()):
                continue
            if any(e["risk_signal"] not in (None, "suspicious", "malicious") for e in engines.values()):
                continue
            if row.get("coverage_status") != "complete_applicable":
                continue
            yield row["member"], row["sha256"], line

    destination.execute("CREATE TABLE completed (member TEXT, digest TEXT, row BLOB, PRIMARY KEY(member, digest)) WITHOUT ROWID")
    destination.executemany("INSERT OR IGNORE INTO completed VALUES (?, ?, ?)", entries())
    destination.commit()


def function(name, result, *args):
    fn = getattr(lib, name)
    fn.restype = result
    fn.argtypes = args
    return fn


lib = c.CDLL("libarchive.so.13")
ptr = c.c_void_p
string = c.c_char_p
integer = c.c_int
new = function("archive_read_new", ptr)
zip_support = function("archive_read_support_format_zip_seekable", integer, ptr)
def optional_function(name, result, *args):
    try:
        return function(name, result, *args)
    except AttributeError:
        return None
support_7z = optional_function("archive_read_support_format_7zip", integer, ptr)
support_rar = optional_function("archive_read_support_format_rar", integer, ptr)
support_rar5 = optional_function("archive_read_support_format_rar5", integer, ptr)
support_tar = optional_function("archive_read_support_format_tar", integer, ptr)
support_raw = optional_function("archive_read_support_format_raw", integer, ptr)
support_gzip = optional_function("archive_read_support_filter_gzip", integer, ptr)
size_is_set = optional_function("archive_entry_size_is_set", integer, ptr)
hardlink = optional_function("archive_entry_hardlink", string, ptr)
symlink = optional_function("archive_entry_symlink", string, ptr)
add_password = function("archive_read_add_passphrase", integer, ptr, string)
open_file = function("archive_read_open_filename", integer, ptr, string, c.c_size_t)
open_memory = function("archive_read_open_memory", integer, ptr, ptr, c.c_size_t)
next_header = function("archive_read_next_header", integer, ptr, c.POINTER(ptr))
pathname = function("archive_entry_pathname_utf8", string, ptr)
filetype = function("archive_entry_filetype", c.c_uint, ptr)
size = function("archive_entry_size", c.c_int64, ptr)
read_data = function("archive_read_data", c.c_ssize_t, ptr, ptr, c.c_size_t)
skip_data = function("archive_read_data_skip", integer, ptr)
archive_error = function("archive_error_string", string, ptr)
free = function("archive_read_free", integer, ptr)


def safe_text(value, limit=512):
    return "".join(ch if ch.isprintable() else "?" for ch in value)[:limit]


def is_zip(data):
    return archive_kind(data) == "zip"


def enable_format(handle, kind):
    if kind == "zip":
        handlers = [zip_support]
    elif kind == "7z":
        handlers = [support_7z]
    elif kind == "rar":
        handlers = [fn for fn in (support_rar, support_rar5) if fn is not None]
    elif kind == "tar":
        handlers = [support_tar]
    elif kind == "gzip":
        handlers = [support_gzip, support_tar, support_raw]
    else:
        return False
    return bool(handlers) and all(fn is not None and fn(handle) == 0 for fn in handlers)


def unsafe_path(name):
    path = name.replace("\\", "/")
    return (path.startswith("/") or ":" in path or ".." in path.split("/"))


def read_member(handle, declared, budget):
    """Bounded reads; never return incomplete member bytes for scanning."""
    if declared is not None and not 0 <= declared <= budget:
        return None, "size_limit"
    deadline = time.monotonic() + MAX_MEMBER_SECONDS
    chunks = bytearray()
    buffer = c.create_string_buffer(256 * 1024)
    while True:
        if time.monotonic() >= deadline:
            return None, "member_read_timeout"
        remaining = budget - len(chunks)
        count = read_data(handle, buffer, min(len(buffer), remaining + 1))
        if count < 0:
            return None, "archive_read_error"
        if count == 0:
            break
        if count > remaining:
            return None, "size_limit"
        chunks.extend(buffer.raw[:count])
    if declared is not None and len(chunks) != declared:
        return None, "declared_size_mismatch"
    return bytes(chunks), None


class Batch:
    def __init__(self, output, password, isolation):
        self.output = output
        self.password = password
        self.isolation = isolation
        self.scanner = build_course_scanner()
        self.clamav = self.scanner.clamav_engine
        self.counts = Counter()
        self.last = 0.0
        self.started = time.monotonic()
        self.scan_started = None
        self.scan_seconds = None
        self.archive_name = output.name
        self.complete = False
        self.archive_digest = None
        self.verified_bytes = 0
        self.report_digest = None
        self.previous = None
        self.profile_id = None
        self.profile_record = None
        self.retry_timeouts = os.environ.get("AEGISAV_RETRY_CLAM_TIMEOUT", "0") == "1"
        self.workers = int(os.environ.get("AEGISAV_SCAN_WORKERS", "1"))
        if not 1 <= self.workers <= MAX_WORKERS:
            raise ValueError("AEGISAV_SCAN_WORKERS must be between 1 and 4")
        self.pool = ThreadPoolExecutor(self.workers) if self.workers > 1 else None
        self.pending = deque()
        self.pending_bytes = 0
        self.source_versions = {
            "course_scan": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        }
        import aegisav.course_scanner as core
        for name in ("course_scanner.py", "course_hashes.py", "scanner.py", "hashes.py", "file_formats.py", "pe.py", "file_features.py", "yara_engine.py",
                     "clamav_engine.py", "ml_engine.py", "runtime.py", "native_ssdeep.py", "archive_view.py", "yara_scope.py",
                     "course_static_sigma.py", "static_sigma.py", "behavior.py", "limits.py", "ml_worker.py", "course_profiles.py", "rule_cache.py",
                     "pdf_static_views.py", "course_forkserver.py", "ember_features.py", "scan_process.py"):
            code = Path(core.__file__).with_name(name)
            self.source_versions[name] = hashlib.sha256(code.read_bytes()).hexdigest()

    @property
    def engine_names(self):
        return ENGINE_NAMES | {"sigma_static"} if self.scanner.sigma is not None else ENGINE_NAMES

    def freeze_profile(self):
        from importlib.metadata import version, PackageNotFoundError
        dependencies = {}
        for package in ("yara-x", "pefile", "ppdeep", "tlsh-python", "PyYAML",
                        "lightgbm", "numpy", "scikit-learn", "scipy", "signify"):
            try:
                dependencies[package] = version(package)
            except PackageNotFoundError:
                dependencies[package] = "unavailable"
        self.profile_record = {
            "rule_profile": os.environ.get("AEGISAV_RULE_PROFILE", "public"),
            "engines": sorted(self.engine_names),
            "sigma_limit": getattr(self.scanner.sigma, "limit", None),
            "fusion": "evidence-or-v1",
            "policy": SCAN_POLICY_VERSION, "features": FEATURE_VERSION,
            "code": self.source_versions, "dependencies": dependencies,
            "artifacts": list(self.scanner._artifacts()),
            "python": sys.version.split()[0],
            "deployment_sha256": hashlib.sha256(json.dumps(self.source_versions, sort_keys=True).encode()).hexdigest(),
            "clamav_engine": self.clamav.engine_version,
            "max_member": MAX_MEMBER, "max_pe": MAX_PE, "nested_bytes": MAX_NESTED_BYTES,
            "nested_members": MAX_NESTED_MEMBERS, "max_depth": MAX_DEPTH,
            "nested_expansion_ratio": NESTED_EXPANSION_RATIO, "member_read_seconds": MAX_MEMBER_SECONDS,
            "retry_timeouts": self.retry_timeouts, "scan_workers": self.workers,
        }
        self.profile_id = hashlib.sha256(json.dumps(self.profile_record, sort_keys=True).encode()).hexdigest()

    def coverage_complete(self):
        return (self.complete and not any(self.counts[state] for state in GAP_STATES)
                and not self.counts["incomplete_detection"]
                and not self.counts["container_incomplete"])

    def status(self, state):
        status = {
            "state": state,
            "archive": self.archive_name,
            "archive_walk_completed": self.complete,
            "coverage_complete": state == "finished" and self.coverage_complete(),
            "profile_id": self.profile_id,
            "scan_profile": self.profile_record,
            "archive_sha256": self.archive_digest,
            "verified_archive_bytes": self.verified_bytes,
            "report_sha256": self.report_digest,
            "elapsed_seconds": round(time.monotonic() - self.started, 6),
            "counts": self.counts,
            "clamav_engine": self.clamav.engine_version,
            "clamav_database": self.clamav.artifact_version,
            "fuzzy_engine": self.scanner.fuzzy_version,
            "isolation": self.isolation,
            "max_member_bytes": MAX_MEMBER,
            "aegisav_pe_max_bytes": MAX_PE,
        }
        if self.scan_started is not None:
            elapsed = self.scan_seconds if self.scan_seconds is not None else time.monotonic() - self.scan_started
            fresh = self.counts["member_processed"] - self.counts["resumed_member"]
            status.update(scan_seconds=round(elapsed, 6), fresh_leaves=fresh,
                          fresh_leaves_per_second=fresh / elapsed if elapsed > 0 else None)
        pending = self.output / "status.tmp"
        pending.write_text(json.dumps(status, ensure_ascii=True, indent=2) + "\n", encoding="ascii")
        pending.replace(self.output / "status.json")
        self.last = time.monotonic()

    def verify_source(self, source, expected):
        self.status("verifying_archive")
        digest = hashlib.sha256()
        with source.open("rb") as stream:
            while chunk := stream.read(4 * 1024 * 1024):
                digest.update(chunk)
                self.verified_bytes += len(chunk)
                if time.monotonic() - self.last >= 10:
                    self.status("verifying_archive")
        self.archive_digest = digest.hexdigest()
        if self.archive_digest != expected:
            self.status("archive_digest_mismatch")
            return False
        return True

    def open_checkpoint(self, directory, expected):
        old = json.loads((directory / "status.json").read_text(encoding="ascii"))
        boot = re.findall(r"(?:^|\s)boot=([a-f0-9-]+)(?=\s|$)", self.isolation)
        if (len(boot) != 1 or re.findall(r"(?:^|\s)boot=([a-f0-9-]+)(?=\s|$)", old.get("isolation", "")) != boot
                or old.get("archive") != self.archive_name or old.get("archive_sha256") != expected
                or self.archive_digest != expected or old.get("scan_profile") != self.profile_record
                or old.get("clamav_engine") != self.clamav.engine_version
                or old.get("clamav_database") != self.clamav.artifact_version
                or self.profile_id is None or old.get("profile_id") != self.profile_id):
            raise ValueError("Checkpoint archive, boot, or complete scan profile mismatch; start a new report")
        self.status("indexing_checkpoint")
        self.previous = sqlite3.connect(self.output / "checkpoint.sqlite3")
        with (directory / "members.jsonl").open("rb") as rows:
            if old.get("report_sha256"):
                if hashlib.file_digest(rows, "sha256").hexdigest() != old["report_sha256"]:
                    raise ValueError("Checkpoint report digest mismatch")
                rows.seek(0)
            index_completed_rows(rows, self.previous, self.profile_id, self.engine_names)

    def finish_next(self):
        member, content, future, options = self.pending.popleft()
        self.pending_bytes -= len(content)
        self.finish_member(member, content, *future.result(), **options)

    def drain(self):
        while self.pending:
            self.finish_next()

    def record_gap(self, path, state, **fields):
        self.drain()  # Keep report rows in archive order.
        self.record(path, state, **fields)

    def record(self, path, state, **fields):
        self.counts[state] += 1
        self.report.write(json.dumps({"member": path, "status": state, **fields}, ensure_ascii=True) + "\n")
        if time.monotonic() - self.last >= 10:
            self.report.flush()
            self.status("scanning")

    def walk(self, source, path, depth=0, quota=None, kind="zip"):
        handle = new()
        if not handle:
            raise MemoryError("Cannot initialize archive reader")

        def detail():
            return safe_text((archive_error(handle) or b"").decode("utf-8", "replace"))

        # Additional per-container expansion bound. The root course ZIP is
        # streamed from disk and retains the per-member budget.
        local_remaining = None if isinstance(source, Path) else min(
            MAX_NESTED_BYTES, max(1024**2, len(source) * NESTED_EXPANSION_RATIO))
        try:
            if not enable_format(handle, kind):
                self.record_gap(path, "skipped_unsupported_archive", archive_type=kind, detail=detail())
                return False
            if self.password and add_password(handle, self.password) != 0:
                self.record_gap(path, "archive_error", detail=detail())
                return False
            if isinstance(source, Path):
                status = open_file(handle, os.fsencode(source), 1024 * 1024)
            else:
                backing = c.c_char_p(source)
                status = open_memory(handle, backing, len(source))
            if status != 0:
                self.record_gap(path, "archive_error", detail=detail(), archive_type=kind)
                return False
            entry = ptr()
            ordinal = 0
            while True:
                entry.value = None
                result = next_header(handle, c.byref(entry))
                if result == 1:
                    return True
                if result < -20 or not entry:
                    self.record_gap(path, "archive_error", detail=detail(), archive_type=kind)
                    return False
                ordinal += 1
                raw_label = (pathname(entry) or b"(unnamed)").decode("utf-8", "replace")
                label = safe_text(raw_label, 160)
                member = f"{path}!/{ordinal}:{label}"
                mode = filetype(entry)
                length = size(entry) if size_is_set is None or size_is_set(entry) else None
                if quota is not None:
                    if quota[1] <= 0:
                        self.record_gap(path, "skipped_nested_budget", reason="member_count")
                        return False
                    quota[1] -= 1
                if unsafe_path(raw_label):
                    self.record_gap(member, "skipped_unsafe_path")
                elif mode == stat.S_IFDIR:
                    pass
                elif (mode != stat.S_IFREG or (hardlink and hardlink(entry))
                      or (symlink and symlink(entry))):
                    self.record_gap(member, "skipped_non_regular")
                else:
                    limit = min(MAX_MEMBER,
                                quota[0] if quota is not None else MAX_MEMBER,
                                local_remaining if local_remaining is not None else MAX_MEMBER)
                    if length is not None and (length < 0 or length > limit):
                        self.record_gap(member, "skipped_size_limit" if length > MAX_MEMBER else "skipped_nested_budget",
                                    size_bytes=length)
                        if kind != "zip" or local_remaining is not None:
                            # Avoid unbounded decompress-to-skip on nested/solid archives.
                            return False
                    else:
                        content, error = read_member(handle, length, limit)
                        if error:
                            self.record_gap(member, "member_read_error", size_bytes=length,
                                        reason=error, detail=detail())
                            if error in {"member_read_timeout", "size_limit"}:
                                # Do not continue expanding a member past the budget.
                                return False
                        else:
                            actual = len(content)
                            if quota is not None:
                                quota[0] -= actual
                            if local_remaining is not None:
                                local_remaining -= actual
                            nested = archive_kind(content)
                            if nested:
                                self.drain()
                                before = sum(self.counts[state] for state in GAP_STATES) + self.counts["container_incomplete"] + self.counts["incomplete_detection"]
                                if depth >= MAX_DEPTH:
                                    self.record_gap(member, "skipped_nested_depth", archive_type=nested)
                                    traversed = False
                                else:
                                    traversed = self.walk(content, member, depth + 1,
                                                          quota if quota is not None else [MAX_NESTED_BYTES, MAX_NESTED_MEMBERS],
                                                          kind=nested)
                                self.drain()
                                after = sum(self.counts[state] for state in GAP_STATES) + self.counts["container_incomplete"] + self.counts["incomplete_detection"]
                                coverage = "complete" if traversed and before == after else "incomplete"
                                # A readable container always gets static byte detection.
                                # It is counted independently from its children.
                                self.scan_member(member, content, role="container",
                                                 container_coverage=coverage)
                            else:
                                self.scan_member(member, content)
                if skip_data(handle) < -20:
                    self.record_gap(path, "archive_error", detail=detail(), archive_type=kind)
                    return False
        finally:
            free(handle)

    def check_profile(self):
        if self.profile_record is not None and (
                tuple(self.profile_record["artifacts"]) != self.scanner._artifacts()
                or self.profile_record["clamav_engine"] != self.clamav.engine_version):
            raise RuntimeError("scan_profile_changed_during_run")

    def scan_member(self, member, content, role="leaf", container_coverage=None):
        digest = hashlib.sha256(content).hexdigest()
        if self.previous is not None and role == "leaf":
            old = self.previous.execute("SELECT row FROM completed WHERE member = ? AND digest = ?",
                                        (member, digest)).fetchone()
            if old is not None:
                self.check_profile()
                self.drain()
                row = json.loads(old[0])
                self.counts["resumed_member"] += 1
                self.record_member(member, digest, len(content), row["aegisav"], row["engines"],
                                   role=role, analysis=row.get("file_analysis", {}),
                                   coverage_status=row["coverage_status"], reused=True,
                                   feature_review=row["feature_review"], static_views=row.get("static_views"))
                return
        options = {"digest": digest, "role": role, "container_coverage": container_coverage}
        if self.pool is None:
            self.finish_member(member, content, *self.inspect(content, digest), **options)
            return
        while self.pending and (len(self.pending) >= self.workers * 2
                                or self.pending_bytes + len(content) > MAX_PENDING_BYTES):
            self.finish_next()
        self.pending.append((member, content, self.pool.submit(self.inspect, content, digest), options))
        self.pending_bytes += len(content)

    def inspect(self, content, digest):
        """Run the engines only. Counters and report rows stay on the walking thread."""
        started = time.monotonic()
        views = None
        try:
            result = self.scanner.scan(content)
            if result["sha256"] != digest:
                raise RuntimeError("scanner_digest_mismatch")
            engines = result["engines"]
            analysis = result["file_analysis"]
            views = result.get("static_views")
        except Exception as exc:
            # A processing failure is not a negative result. Preserve identity
            # and attempt the existing independent ClamAV fallback.
            analysis = {"file_type": "unknown", "review_signals": [], "limitations": ["scanner_failed"]}
            engines = {name: engine_result(name, "error", engine_version="unknown",
                                           reason=type(exc).__name__) for name in self.engine_names}
            try:
                engines["clamav"] = self.clamav.scan(content)
            except Exception:
                pass
        return engines, analysis, views, (time.monotonic() - started) * 1000

    def finish_member(self, member, content, engines, analysis, views, scan_ms, *, digest, role, container_coverage):
        if self.retry_timeouts and engines.get("clamav", {}).get("status") == "timeout":
            original = engines["clamav"]
            expected = (self.clamav.engine_version, self.clamav.artifact_version)
            if self.clamav.probe() and expected == (self.clamav.engine_version, self.clamav.artifact_version):
                replacement = self.clamav.scan(content)
                replacement["attempts"] = [{"status": original["status"], "elapsed_ms": original.get("elapsed_ms")},
                                           {"status": replacement["status"], "elapsed_ms": replacement.get("elapsed_ms")}]
                engines["clamav"] = replacement
        # A changed signature DB invalidates the frozen evaluation run.
        self.check_profile()
        scan_summary = {}
        for name in sorted(self.engine_names):
            engine = engines.get(name) or engine_result(name, "error", engine_version="unknown", reason="missing_result")
            evidence = []
            for item in engine.get("evidence", [])[:20]:
                if isinstance(item, dict):
                    item = item.get("signature") or item.get("rule_id") or item.get("sha256") or item.get("reason") or ""
                evidence.append(safe_text(str(item), 160))
            scan_summary[name] = {"status": engine["status"], "elapsed_ms": engine.get("elapsed_ms"),
                                  "risk_signal": engine.get("risk_signal"),
                                  "evidence": evidence, "engine_version": engine.get("engine_version"),
                                  "artifact_version": engine.get("artifact_version")}
            for field in ("reason", "algorithm_errors", "attempts", "matched_rule_count", "evidence_truncated"):
                if field in engine:
                    scan_summary[name][field] = engine[field]
            if len(engine.get("evidence", [])) > 20:
                scan_summary[name]["evidence_truncated"] = True
        coverage_status = "complete_applicable" if all(map(complete, scan_summary.values())) else "incomplete"
        # Non-PE is a routing decision, not an omitted scan.
        aegisav = "scanned" if analysis.get("pe_valid") else "non_pe_scanned"
        if analysis.get("file_type") == "invalid_pe":
            aegisav = "invalid_pe_scanned"
        if analysis.get("pe_valid") and len(content) > MAX_PE:
            aegisav = "large_pe_scanned"
        self.record_member(member, digest, len(content), aegisav, scan_summary,
                           scan_ms=round(scan_ms, 3),
                           feature_review=review_flags(engines),
                           role=role, analysis=analysis, coverage_status=coverage_status,
                           container_coverage=container_coverage, static_views=views)

    def record_member(self, member, digest, size_bytes, aegisav, scan_summary, *,
                      feature_review, role="leaf", analysis=None, coverage_status="incomplete", container_coverage=None, static_views=None, **fields):
        prefix = "container_" if role == "container" else ""
        positives = {name for name in ENGINE_NAMES
                     if scan_summary[name]["risk_signal"] in ("suspicious", "malicious")}
        fusion = {}
        for key, names in (("full", ENGINE_NAMES), ("without_clamav", ENGINE_NAMES - {"clamav"})):
            state = ("alert" if positives & names else
                     "no_alert" if all(complete(scan_summary[n]) for n in names) else "incomplete")
            fusion[key] = state
            self.counts[prefix + key + "_" + state] += 1
        for name in positives:
            self.counts[prefix + name + "_alert"] += 1
            if len(positives) == 1:
                self.counts[prefix + name + "_only_alert"] += 1
        for key, hit in feature_review.items():
            self.counts[prefix + key] += int(hit)
        self.counts[prefix + "alert_or_sigma_review"] += int(bool(positives) or feature_review["sigma_feature"])
        clam = scan_summary["clamav"]
        self.counts[prefix + "clamav_" + clam["status"]] += 1
        self.counts[prefix + "aegisav_" + aegisav] += 1
        if any(e["status"] == "matched" for e in scan_summary.values()):
            self.counts[prefix + "any_engine_match"] += 1
        if static_views is not None:
            fields["static_views"] = static_views
            # A decoding gap limits the extra view only. The raw bytes were scanned.
            self.counts[prefix + "pdf_view_" + ("partial" if static_views["gaps"] else "complete")] += 1
        if coverage_status != "complete_applicable":
            self.counts["incomplete_detection"] += 1
        if container_coverage == "incomplete":
            self.counts["container_incomplete"] += 1
        if analysis and analysis.get("review_signals"):
            self.counts[prefix + "feature_review"] += 1
        self.record(member, "container_processed" if role == "container" else "member_processed",
                    sha256=digest, size_bytes=size_bytes, aegisav=aegisav,
                    engines=scan_summary, file_analysis=analysis or {}, record_role=role,
                    coverage_status=coverage_status, container_coverage=container_coverage,
                    fusion=fusion, feature_review=feature_review, profile_id=self.profile_id, **fields)


def main():
    if sys.platform != "linux" or os.getuid() == 0 or len(sys.argv) not in (4, 5, 6):
        raise SystemExit("Run as an unprivileged user inside Ubuntu")
    source, output, password_file = map(Path, sys.argv[1:4])
    if source.name not in ARCHIVES and source.name != "benign-control.zip":
        raise SystemExit("Unexpected archive name")
    isolation = subprocess.check_output(["/usr/local/bin/aegisav-isolation-check"], text=True).strip()
    if not isolation.startswith("AEGISAV_ISOLATION PASS "):
        raise SystemExit("Isolation check failed")
    output.mkdir(mode=0o700)
    run = Batch(output, password_file.read_bytes().strip(), isolation)
    run.archive_name = source.name
    if not run.clamav.probe():
        run.status("clamav_unavailable")
        return 2
    run.freeze_profile()
    if len(sys.argv) >= 5 and not run.verify_source(source, sys.argv[4]):
        return 2
    try:
        if len(sys.argv) == 6:
            run.open_checkpoint(Path(sys.argv[5]), sys.argv[4])
        run.scan_started = time.monotonic()
        run.status("scanning")
        members = output / "members.jsonl"
        with members.open("x", encoding="ascii", buffering=64 * 1024) as run.report:
            walked = run.walk(source, source.name)
            run.drain()
            run.complete = walked
        run.scan_seconds = time.monotonic() - run.scan_started
        if not run.clamav.probe():
            raise RuntimeError("clamav_version_unverified_at_finish")
        run.check_profile()
        with members.open("rb") as stream:
            run.report_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    except Exception:
        run.status("failed")
        raise
    finally:
        if run.pool is not None:
            run.pool.shutdown(cancel_futures=True)
        if run.previous is not None:
            run.previous.close()
    run.status("finished" if run.complete else "archive_read_incomplete")
    return 0 if run.complete else 3


if __name__ == "__main__":
    raise SystemExit(main())
