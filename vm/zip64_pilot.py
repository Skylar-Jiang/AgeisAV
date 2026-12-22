"""Bounded development scan of a single existing archive in the offline Ubuntu VM."""

import argparse
import errno
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing, nullcontext
import getpass
import hashlib
import json
import os
from pathlib import Path
import random
import stat
import struct
import subprocess
import sys
from threading import Event
import time
import warnings
import zipfile
import zlib

MIB = 1024**2
MAX_MEMBER = 16 * MIB
MAX_MEMBERS = 100_000
MAX_SELECTION_BYTES = 8192
MAX_BATCHES = 4
MAX_PENDING_REPORTS = 32
READ_BUDGET = 256 * MIB


def password_line(raw):
    """Read a single password line, preserving spaces and an optional line ending."""
    value = raw.removesuffix(b"\n").removesuffix(b"\r")
    if not value or b"\n" in value or b"\r" in value:
        raise ValueError("Password file must contain one nonempty line")
    return value


def retryable_row(row):
    if row["status"] == "duplicate":
        return False
    if row["status"] != "completed":
        return True
    return any(engine["status"] not in {"matched", "no_match", "not_applicable"}
               for engine in row["report"].get("engines", {}).values())


def summarize_engine(engine):
    summary = {key: engine[key] for key in ("status", "artifact_version", "engine_version", "elapsed_ms")}
    for key in ('risk_signal', 'informational_only'):
        if key in engine:
            summary[key] = engine[key]
    if engine.get("reason"):
        summary["reason"] = engine["reason"]
    if engine.get("hashes") is not None:
        summary["hashes"] = engine["hashes"]
    if engine["engine_id"] == "yara_x":
        # Rule provenance is needed to separate course-authored and public hits.
        # Export metadata only; omit matched patterns and sample offsets.
        summary["evidence"] = [
            {key: item[key] for key in ("rule_id", "version", "source", "rule_origin", "rule_kind", "informational", "scope")
             if key in item} for item in engine.get("evidence", [])
        ]
    # Keep the resource diagnosis without exporting any signature or sample strings.
    if engine["engine_id"] == "clamav" and engine["status"] == "error":
        for item in engine["evidence"]:
            signature = item.get("signature", "")
            if signature.startswith("Heuristics.Limits.Exceeded"):
                summary["reason"] = ("max_scan_size" if signature == "Heuristics.Limits.Exceeded.MaxScanSize"
                                     else "scan_limit")
    return summary


def summarize_batch(rows, seconds):
    """Count completed reports only. A match need not imply a malicious verdict."""
    formats, engines, matches = {}, {}, Counter()
    times = []
    for row in rows:
        if row["status"] != "completed":
            continue
        report = row["report"]
        kind = report.get("format_hint") or row.get("file_format", "pe")
        formats.setdefault(kind, Counter())[report["verdict"]] += 1
        matched = []
        for name, engine in report["engines"].items():
            status = engine["status"]
            engines.setdefault(name, Counter())[status] += 1
            if status == "matched":
                matched.append(name)
        matches["+".join(sorted(matched)) or "none"] += 1
        times.append(row["worker_seconds"])
    times.sort()
    count = len(times)
    return {"format_verdicts": formats, "engine_statuses": engines, "match_combinations": matches,
            "completed_per_second": count / seconds if seconds > 0 else None,
            "worker_p50_seconds": times[(count - 1) // 2] if times else None,
            "worker_p95_seconds": times[(95 * count - 1) // 100] if times else None}


def inspect_archive(stream):
    # The runtime is pinned to Python 3.12. Bound ZipFile's metadata allocation first.
    end = zipfile._EndRecData(stream)
    if not end:
        raise ValueError("Missing ZIP directory")
    _, disk, directory_disk, on_disk, members, size, offset, comment_size, _, _ = end
    zip64_footer = 76 if end[0] == b"PK\x06\x06" else 0
    stream.seek(0, os.SEEK_END)
    if (disk or directory_disk or on_disk != members or members > MAX_MEMBERS
            or not 0 <= size <= 16 * MIB or not 0 <= offset
            or offset + size + zip64_footer + 22 + comment_size != stream.tell()):
        raise ValueError("Invalid or out-of-budget ZIP directory")
    stream.seek(offset)
    directory = stream.read(size)
    position = 0
    for _ in range(members):
        if (position + 46 > size
                or directory[position:position + 4] != b"PK\x01\x02"
                or directory[position + 34:position + 36] != b"\0\0"):
            raise ValueError("Invalid ZIP directory entry")
        position += 46 + sum(struct.unpack_from("<3H", directory, position + 28))
    if position != len(directory) or len(directory) != size:
        raise ValueError("ZIP directory count or size mismatch")
    return members


def read_sample_selection(path, files):
    digest, indices, _ = read_sample_batches([path], files)
    return digest, indices


def read_sample_batches(paths, files):
    """Join disjoint replay selections under one digest and one scan budget."""
    if not 1 <= len(paths) <= MAX_BATCHES:
        raise ValueError("Expected 1–4 saved selections")
    digest = None
    indices, sizes = [], []
    allowed = set(files)
    for path in paths:
        current, batch, lengths = _read_selection(path, allowed)
        if digest is not None and current != digest:
            raise ValueError("All selections must use the same archive SHA-256")
        digest = current
        indices.extend(batch)
        sizes.extend(lengths)
        if len(sizes) > MAX_BATCHES:
            raise ValueError("Expected at most four batches")
        allowed.difference_update(batch)
    return digest, indices, sizes


def _read_selection(path, allowed):
    with path.open("rb") as source:
        raw = source.read(MAX_SELECTION_BYTES + 1)
    if len(raw) > MAX_SELECTION_BYTES:
        raise ValueError("Saved selection exceeds its size budget")
    selection = json.loads(raw)
    if not isinstance(selection, dict):
        raise ValueError("Expected a saved selection object")
    digest = selection.get("archive_sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("Saved selection requires an archive SHA-256")
    indices = selection.get("sample_indices")
    if not isinstance(indices, list):
        raise ValueError("Expected saved file indices")
    sizes = selection.get("batch_sizes", [len(indices)])
    if (not isinstance(sizes, list) or not 1 <= len(sizes) <= MAX_BATCHES
            or any(type(n) is not int or not 1 <= n <= 32 for n in sizes) or sum(sizes) != len(indices)
            or any(type(i) is not int or i not in allowed for i in indices) or len(set(indices)) != len(indices)):
        raise ValueError("Each batch requires 1–32 distinct file indices without overlap")
    return digest, indices, sizes


def archive_unchanged(source, original):
    current = os.fstat(source.fileno())
    return (current.st_size, current.st_mtime_ns, current.st_ctime_ns) == (
        original.st_size, original.st_mtime_ns, original.st_ctime_ns)


def verify_archive(source, expected, *, record=False, pin=None):
    """Bind a full SHA-256 to a canonical map of nonzero 1 MiB pages."""
    source.seek(0)
    proof = {}
    if not record and pin is None:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    else:
        if pin is not None and not expected:
            raise ValueError("Sparse replay requires a saved archive SHA-256")
        size = os.fstat(source.fileno()).st_size
        pages = hashlib.sha256(b"AegisAV-sparse-v1\0" + struct.pack("<Q", size))
        full = hashlib.sha256()
        zeros = bytes(MIB)
        offset = 0
        while offset < size:
            if pin is not None:
                # Only replay uses extent hints. A filesystem reporting dense
                # data still produces the same pin, reading every page.
                try:
                    position = os.lseek(source.fileno(), offset, os.SEEK_DATA)
                except OSError as error:
                    if error.errno == errno.ENXIO:
                        break
                    raise
                offset = position // MIB * MIB
                source.seek(offset)
            count = min(MIB, size-offset)
            block = source.read(count)
            if len(block) != count:
                raise ValueError("Short read during archive verification")
            if pin is None:
                full.update(block)
            if block != zeros[:count]:
                pages.update(struct.pack("<Q", offset) + hashlib.sha256(block).digest())
            offset += count
        digest = full.hexdigest() if pin is None else expected
        pages.update(bytes.fromhex(digest))
        if pin is not None and pages.hexdigest() != pin:
            raise ValueError("Sparse pin does not match this projection and archive SHA-256")
        proof = {"sparse_pin": pages.hexdigest(),
                 "archive_verification": "full_sha256" if pin is None else "sparse_v1"}
    if expected is not None and digest != expected:
        raise ValueError("Saved selection does not match this archive SHA-256")
    return digest, proof


def large_first_order(package, indices):
    """Give up to eight large members a head start without sorting the entire tail."""
    members = package.infolist()
    # Reordering must never change which members fit the aggregate read budget.
    if sum(members[i].file_size for i in indices) > READ_BUDGET:
        return indices
    # Stable ties keep the original first occurrence of duplicate content.
    first = sorted(indices, key=lambda i: -members[i].file_size)[:8]
    return first + [i for i in indices if i not in first]


def read_members(package, password, indices, prefix_screen, include_pdf, include_other, reader=None):
    from aegisav.file_formats import static_format

    if prefix_screen and include_other:
        raise ValueError("Other formats require a complete read without prefix screening")
    include_pdf = include_pdf or include_other
    formats = {"pe", "pdf"} if include_pdf else {"pe"}
    if include_other:
        formats.add("other")
    remaining_bytes = READ_BUDGET
    for index in indices:
        member = package.infolist()[index]
        row = {"index": index, "size_bytes": member.file_size}
        reason = None
        if member.is_dir() or not member.file_size:
            reason = "empty_member"
        elif member.file_size > MAX_MEMBER:
            reason = "member_byte_limit"
        elif member.compress_size > 2 * MAX_MEMBER:
            reason = "compressed_byte_limit"
        elif member.file_size > remaining_bytes:
            reason = "batch_byte_budget"
        if reason:
            yield dict(row, status="size_limit", reason=reason), None
            continue
        if (stat.S_ISLNK(member.external_attr >> 16)
                or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            yield dict(row, status="unsupported_member", reason=(
                "symlink_member" if stat.S_ISLNK(member.external_attr >> 16) else "unsupported_compression")), None
            continue
        remaining_bytes -= member.file_size
        started = time.perf_counter()
        try:
            with package.open(member, pwd=password) as source:
                if reader is not None:
                    reader(source)
                data = None
                if not prefix_screen or static_format(source.peek(9)[:9]) in formats:
                    data = source.read(member.file_size + 1)
            if data is not None and len(data) != member.file_size:
                raise ValueError("Size mismatch")
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error) as error:
            message = str(error).lower()
            reason = "member_read_failed"
            if isinstance(error, zlib.error):
                reason = "zip_decompression_failed"
            elif "password" in message or "encrypted" in message:
                reason = "password_rejected"
            elif "crc" in message:
                reason = "crc_mismatch"
            elif "size" in message:
                reason = "zip_size_mismatch"
            yield dict(row, status="read_error", reason=reason,
                       read_seconds=time.perf_counter() - started), None
            continue
        row["read_seconds"] = time.perf_counter() - started
        if data is None:
            yield dict(row, status="unsupported_prefix" if include_pdf else "non_pe_prefix"), None
            continue
        file_format = static_format(data)
        if include_other and file_format is None:
            file_format = "other"
        if file_format not in formats:
            yield dict(row, status="unsupported_format" if include_pdf else "not_pe"), None
            continue
        if include_pdf:
            row["file_format"] = file_format
        row["sha256"] = hashlib.sha256(data).hexdigest()
        yield row, data
        del data


def scan_sample(package, password, indices, scan, *, prefix_screen=False, include_pdf=False, include_other=False,
                workers=1, cancel=None, reader=None, lookup=None):
    if workers not in (1, 2):
        raise ValueError("Expected one or two workers")
    seen = set()
    pending = deque()

    def run(row, data):
        started = time.perf_counter()
        report = scan(data, row["sha256"])
        row["worker_seconds"] = time.perf_counter() - started
        if report.get("status") is None:
            row.update(status="completed", report=report)
        else:
            row.update(status=report["status"])
            if report.get("reason"):
                row["reason"] = report["reason"]
        return row

    def finish(row):
        if row["status"] == "completed":
            if not retryable_row(row):
                seen.add(row["sha256"])
            if row["report"].get("pe_validation") == "failed":
                row["file_format"] = "invalid_pe"
        return row

    members = read_members(package, password, indices, prefix_screen, include_pdf, include_other, reader)
    with ThreadPoolExecutor(max_workers=2) if workers == 2 else nullcontext() as pool:
        try:
            for row, data in members:
                # Drain before a skip, a possible retry, or a second active PE.
                if pending and (data is None or row["sha256"] in seen or any(
                        previous["sha256"] == row["sha256"] or
                        (previous.get("file_format", "pe") == row.get("file_format", "pe") == "pe"
                         and not future.done()) for previous, future in pending)):
                    while pending:
                        yield finish(pending.popleft()[1].result())
                if data is None:
                    yield row
                elif lookup is not None and (previous := lookup(row["sha256"])) is not None:
                    yield dict(row, status="duplicate", duplicate_of=previous)
                elif row["sha256"] in seen:
                    yield dict(row, status="duplicate")
                elif pool is None:
                    yield finish(run(row, data))
                else:
                    pending.append((row, pool.submit(run, row, data)))
                    # Wait for either slot. Buffer only completed reports behind
                    # a slow predecessor, never a queue of unread sample bytes.
                    active = [f for _, f in pending if not f.done()]
                    if len(active) == 2:
                        wait(active, return_when=FIRST_COMPLETED)
                    # Fatal worker failures must not wait behind an earlier report.
                    for _, future in pending:
                        if future.done():
                            future.result()
                    while pending and (pending[0][1].done() or len(pending) >= MAX_PENDING_REPORTS):
                        yield finish(pending.popleft()[1].result())
                del data
            while pending:
                yield finish(pending.popleft()[1].result())
        except BaseException:
            # Includes generator close on deadline and an operator interrupt.
            if cancel is not None:
                cancel.set()
            for _, future in pending:
                future.result()
            raise


class AdaptiveDeferral:
    """Per invocation. scan_sample never runs two PE workers at once."""
    def __init__(self):
        self.recent = deque(maxlen=4)

    def should_defer(self, data):
        return data.startswith(b"MZ") and len(data) < MIB and sum(self.recent) >= 2

    def observe(self, report):
        if report.get("file_format", "pe") == "pe":
            self.recent.append(report["engines"]["clamav"]["status"] == "matched")


def bounded_scanner(command, workers, deadline, cancel, include_pdf, *, clamav_only=False,
                    command_factory=None, adaptive=None, defer_ml=False):
    """Share worker limits/timing while preserving the opt-in adaptive ML policy."""
    from aegisav.scan_process import ProcessScanner
    from aegisav.tasks import ScanStopped

    def scan(data, digest):
        if time.monotonic() >= deadline:
            return {"status": "timed_out", "reason": "session_deadline_exceeded"}
        memory = 2048 * MIB
        if workers == 2:
            available = next(line for line in Path("/proc/meminfo").read_text().splitlines()
                             if line.startswith("MemAvailable:"))
            if int(available.split()[1]) < 1024**2:
                cancel.set()
                raise RuntimeError("Guest memory reserve reached")
            if not data.startswith(b"MZ"):
                memory = 512 * MIB
        defer = defer_ml or (adaptive is not None and adaptive.should_defer(data))
        selected_command = command_factory(defer) if command_factory is not None else command
        runner = ProcessScanner(command=selected_command, memory_bytes=memory)
        try:
            report = runner.scan(data, cancel, min(deadline, time.monotonic() + 90))
        except ScanStopped as error:
            reason = error.status
            if error.status == 'timed_out':
                reason = ("session_deadline_exceeded" if time.monotonic() >= deadline
                          else "worker_deadline_exceeded")
            return {"status": error.status, "reason": reason}
        except ValueError:
            return {"status": "invalid_input_or_configuration" if include_pdf else "invalid_pe_or_configuration"}
        except RuntimeError:
            if not runner.healthy:
                raise
            return {"status": "worker_error"}
        if report["sha256"] != digest or report["size_bytes"] != len(data):
            raise ValueError("Scan report identity mismatch")
        if adaptive is not None:
            adaptive.observe(report)
        return {
            "verdict": report["verdict"],
            **({"defer_ml": defer} if adaptive is not None else {}),
            **({"worker_stages": report["worker_stages"]} if "worker_stages" in report else {}),
            **({"format_hint": report["format_hint"]} if "format_hint" in report else {}),
            **({"review_signals": report["review_signals"]} if "review_signals" in report else {}),
            **({"pe_validation": "failed"} if report.get("file_format") == "invalid_pe" else {}),
            "engines": {name: summarize_engine(engine) for name, engine in report["engines"].items()},
            "model": None if clamav_only else {key: report["engines"]["lightgbm"].get(key)
                              for key in ("score", "threshold", "pe_scope", "feature_elapsed_ms", "inference_elapsed_ms")},
        }

    return scan


def main():
    from aegisav.limits import file_limit
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, help="Number of randomly selected members (default: 24)")
    parser.add_argument("--seed", type=int, help="Random selection seed (default: 20251202)")
    parser.add_argument("--indices-file", type=Path, action="append",
                        help="Replay a saved header. Repeat for up to four disjoint batches of the same archive")
    parser.add_argument("--password-file", type=Path)
    strategy = parser.add_mutually_exclusive_group()
    strategy.add_argument("--defer-ml", action="store_true",
                          help="Offline triage: skip ML only on a ClamAV alert within 350 ms")
    strategy.add_argument("--adaptive-ml", action="store_true",
                          help="Defer ML below 1 MiB after two ClamAV hits in the last four PE scans")
    strategy.add_argument("--clamav-only", action="store_true",
                          help="Offline timing control: only the local clamd engine, no PE validation or model")
    parser.add_argument("--zip-reader-sha256", help="Enable the locally built, digest-pinned libaegis_zip.so")
    verification = parser.add_mutually_exclusive_group()
    verification.add_argument("--record-sparse-pin", action="store_true",
                              help="Record a sparse replay pin during full SHA-256 verification")
    verification.add_argument("--sparse-pin", help="Trusted pin from a previous full scan of this projection")
    parser.add_argument("--prefix-screen", action="store_true",
                        help="Skip full CRC validation for entries without a supported format prefix")
    parser.add_argument("--include-pdf", action="store_true", help="Scan PDF members alongside PE")
    parser.add_argument("--include-other", action="store_true", help="Scan bounded members of any format")
    parser.add_argument("--scan-invalid-pe", action="store_true",
                        help="Keep generic engine results for invalid PE candidates and exclude them from PE ML")
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1, help="Bounded offline scan concurrency")
    parser.add_argument("--large-first", action="store_true",
                        help="Dispatch the eight largest members first and record the original selection")
    args = parser.parse_args()
    if args.large_first and args.workers != 2:
        parser.error("--large-first requires --workers 2")
    if args.sparse_pin is not None and not args.indices_file:
        parser.error("--sparse-pin requires --indices-file")
    if args.indices_file and (args.count is not None or args.seed is not None):
        parser.error("--indices-file cannot be combined with --count or --seed")
    count = args.count if args.count is not None else 24
    seed = args.seed if args.seed is not None else 20251202
    if not 1 <= count <= 32:
        parser.error("Select 1–32 samples")
    if args.include_other and args.prefix_screen:
        parser.error("--include-other requires full reads without --prefix-screen")
    include_pdf = args.include_pdf or args.include_other
    if sys.platform != "linux" or os.getuid() == 0 or file_limit() != MAX_MEMBER:
        parser.error("Requires the isolated VM operator and the default 16 MiB limit")
    isolation = subprocess.check_output(["/usr/local/bin/aegisav-isolation-check"], text=True).strip()
    if not isolation.startswith("AEGISAV_ISOLATION PASS "):
        raise RuntimeError("Guest isolation check did not pass")
    os.umask(0o077)
    reader = None
    if args.zip_reader_sha256 is not None:
        if __package__:
            from .zip_reader import load_reader
        else:
            from zip_reader import load_reader
        reader = load_reader(args.zip_reader_sha256)
    archive = args.archive.expanduser()
    adaptive = AdaptiveDeferral() if args.adaptive_ml else None

    def worker_command(defer):
        if args.clamav_only:
            return [sys.executable, '-B', str(Path(__file__).with_name('clamav_baseline.py'))]
        # Leave headroom under the 90 s process deadline to report a socket
        # timeout together with any evidence from the other engines.
        return [sys.executable, '-B', '-c', 'from aegisav.scan_worker import main; '
                f'main(include_other={args.include_other}, scan_invalid_pe={args.scan_invalid_pe}, '
                f'defer_ml={defer}, clamav_timeout=85)']

    # Extent seeks share the file descriptor with ZipFile. Avoid stale read-ahead.
    with archive.open("rb", buffering=0 if args.sparse_pin is not None else -1) as source:
        original = os.fstat(source.fileno())
        if not stat.S_ISREG(original.st_mode) or original.st_size > 48 * 1024 * MIB:
            raise ValueError("Expected a regular archive up to 48 GiB")
        entries = inspect_archive(source)
        with zipfile.ZipFile(source) as package:
            files = [i for i, m in enumerate(package.infolist()) if not m.is_dir()]
            if not files:
                raise ValueError("No file members")
            expected_archive = None
            if args.indices_file:
                expected_archive, indices, sizes = read_sample_batches(args.indices_file, files)
            else:
                indices = sorted(random.Random(seed).sample(files, min(count, len(files))))
                sizes = [len(indices)]
            if any(package.infolist()[i].flag_bits & 1 for i in indices):
                if args.password_file:
                    fd = os.open(args.password_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as secret:
                        meta = os.fstat(secret.fileno())
                        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                                or meta.st_mode & 0o077 or not 0 < meta.st_size <= 1024):
                            raise ValueError("Password file must be private, owned and bounded")
                        password = password_line(secret.read(1025))
                else:
                    if not sys.stdin.isatty():
                        raise ValueError("ZIP password requires an interactive console or a private file")
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("ZIP password: ").encode("utf-8")
                if not password:
                    raise ValueError("Empty password")
            else:
                password = None
            hash_started = time.perf_counter()
            archive_sha256, proof = verify_archive(source, expected_archive, record=args.record_sparse_pin,
                                                   pin=args.sparse_pin)
            hash_seconds = time.perf_counter() - hash_started
            if reader is not None:
                proof["zip_reader_sha256"] = args.zip_reader_sha256
            if args.large_first:
                proof["selection_indices"] = indices
                indices = large_first_order(package, indices)
            if not archive_unchanged(source, original):
                raise ValueError("Archive changed during verification")
            deadline = time.monotonic() + 600
            cancel = Event()

            scan = bounded_scanner(None, args.workers, deadline, cancel, include_pdf,
                                   clamav_only=args.clamav_only, command_factory=worker_command,
                                   adaptive=adaptive, defer_ml=args.defer_ml)

            statuses = Counter()
            results = []
            with args.output.open("x", encoding="utf-8") as output:
                def record(row):
                    output.write(json.dumps(row, allow_nan=False) + "\n")
                    output.flush()

                record({"schema": 1 if len(sizes) == 1 else 2, "archive_sha256": archive_sha256,
                        "archive_hash_seconds": hash_seconds, **({"batch_sizes": sizes} if len(sizes) > 1 else {}),
                        "entries": entries, **proof,
                        "files": len(files), "size_limit_exclusions": sum(
                            package.infolist()[i].file_size > MAX_MEMBER for i in files),
                        "isolation": isolation, "role": "development", "labels": "unknown",
                        "seed": None if expected_archive is not None else seed,
                        "sample_indices": indices, "prefix_screen": args.prefix_screen,
                        "include_pdf": include_pdf, "include_other": args.include_other, "workers": args.workers,
                        **({"defer_ml": True} if args.defer_ml else {}),
                        **({"adaptive_ml": True} if args.adaptive_ml else {}),
                        **({"clamav_only": True} if args.clamav_only else {}),
                        **({"scan_invalid_pe": True} if args.scan_invalid_pe else {})})
                started = time.perf_counter()
                with closing(scan_sample(package, password, indices, scan, prefix_screen=args.prefix_screen,
                                         include_pdf=include_pdf, include_other=args.include_other,
                                         workers=args.workers, cancel=cancel, reader=reader)) as rows:
                    for row in rows:
                        record(row)
                        results.append(row)
                        statuses[row["status"]] += 1
                        if time.monotonic() >= deadline:
                            break
                stable = archive_unchanged(source, original)
                elapsed = time.perf_counter() - started
                complete = stable and len(results) == len(indices)
                record({"completed": complete,
                        "archive_stable": stable, "status_counts": dict(statuses),
                        "batch_seconds": elapsed,
                        "summary": summarize_batch(results, elapsed) if complete else None})


if __name__ == "__main__":
    main()
