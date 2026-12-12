"""Bounded development scan of a single existing archive in the offline Ubuntu VM."""

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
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

MIB = 1024**2
MAX_MEMBER = 16 * MIB
MAX_MEMBERS = 100_000
MAX_SELECTION_BYTES = 8192
MAX_BATCHES = 4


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


def read_members(package, password, indices, prefix_screen, include_pdf, include_other):
    from aegisav.file_formats import static_format

    if prefix_screen and include_other:
        raise ValueError("Other formats require a complete read without prefix screening")
    include_pdf = include_pdf or include_other
    formats = {"pe", "pdf"} if include_pdf else {"pe"}
    if include_other:
        formats.add("other")
    remaining_bytes = 256 * MIB
    for index in indices:
        member = package.infolist()[index]
        row = {"index": index, "size_bytes": member.file_size}
        if (member.is_dir() or not member.file_size or member.file_size > MAX_MEMBER
                or member.compress_size > 2 * MAX_MEMBER or member.file_size > remaining_bytes):
            yield dict(row, status="size_limit"), None
            continue
        if (stat.S_ISLNK(member.external_attr >> 16)
                or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            yield dict(row, status="unsupported_member"), None
            continue
        remaining_bytes -= member.file_size
        started = time.perf_counter()
        try:
            with package.open(member, pwd=password) as source:
                data = None
                if not prefix_screen or static_format(source.peek(9)[:9]) in formats:
                    data = source.read(member.file_size + 1)
            if data is not None and len(data) != member.file_size:
                raise ValueError("Size mismatch")
        except (OSError, ValueError, RuntimeError, zipfile.BadZipFile):
            yield dict(row, status="read_error", read_seconds=time.perf_counter() - started), None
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
                workers=1, cancel=None):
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
        return row

    def finish(row):
        if row["status"] == "completed":
            seen.add(row["sha256"])
            if row["report"].get("pe_validation") == "failed":
                row["file_format"] = "invalid_pe"
        return row

    members = read_members(package, password, indices, prefix_screen, include_pdf, include_other)
    with ThreadPoolExecutor(max_workers=2) if workers == 2 else nullcontext() as pool:
        try:
            for row, data in members:
                # One previous item may overlap this read. Drain before retrying a
                # digest, reporting a skip, or starting another memory-heavy PE.
                if pending:
                    previous, future = pending[0]
                    if (data is None or row["sha256"] in seen or previous["sha256"] == row["sha256"]
                            or previous.get("file_format", "pe") == row.get("file_format", "pe") == "pe"):
                        pending.popleft()
                        yield finish(future.result())
                if data is None:
                    yield row
                elif row["sha256"] in seen:
                    yield dict(row, status="duplicate")
                elif pool is None:
                    yield finish(run(row, data))
                else:
                    pending.append((row, pool.submit(run, row, data)))
                    if len(pending) == 2:
                        yield finish(pending.popleft()[1].result())
                del data
            if pending:
                yield finish(pending.popleft()[1].result())
        except BaseException:
            # Includes generator close on deadline and an operator interrupt.
            if cancel is not None:
                cancel.set()
            for _, future in pending:
                future.result()
            raise


def main():
    from aegisav.limits import file_limit
    from aegisav.scan_process import ProcessScanner
    from aegisav.tasks import ScanStopped

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--count", type=int, help="Number of randomly selected members (default: 24)")
    parser.add_argument("--seed", type=int, help="Random selection seed (default: 20251202)")
    parser.add_argument("--indices-file", type=Path, action="append",
                        help="Replay a saved header. Repeat for up to four disjoint batches of the same archive")
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--prefix-screen", action="store_true",
                        help="Skip full CRC validation for entries without a supported format prefix")
    parser.add_argument("--include-pdf", action="store_true", help="Scan PDF members alongside PE")
    parser.add_argument("--include-other", action="store_true", help="Scan bounded members of any format")
    parser.add_argument("--scan-invalid-pe", action="store_true",
                        help="Keep generic engine results for invalid PE candidates and exclude them from PE ML")
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1, help="Bounded offline scan concurrency")
    args = parser.parse_args()
    if args.indices_file and (args.count is not None or args.seed is not None):
        parser.error("--indices-file cannot be combined with --count or --seed")
    count = args.count if args.count is not None else 24
    seed = args.seed if args.seed is not None else 20251202
    if not 1 <= count <= 32:
        parser.error("Select 1–32 samples")
    if args.include_other and args.prefix_screen:
        parser.error("--include-other requires full reads without --prefix-screen")
    include_pdf = args.include_pdf or args.include_other
    if sys.platform != "linux" or os.getuid() != 1001 or file_limit() != MAX_MEMBER:
        parser.error("Requires the isolated VM operator and the default 16 MiB limit")
    isolation = subprocess.check_output(["/usr/local/bin/aegisav-isolation-check"], text=True).strip()
    if not isolation.startswith("AEGISAV_ISOLATION PASS "):
        raise RuntimeError("Guest isolation check did not pass")
    os.umask(0o077)
    archive = args.archive.expanduser()
    command = [
        sys.executable, '-B', '-c', 'from aegisav.scan_worker import main; '
        f'main(include_other={args.include_other}, scan_invalid_pe={args.scan_invalid_pe})',
    ] if args.include_other or args.scan_invalid_pe else None

    with archive.open("rb") as source:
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
                        password = secret.read(1025)
                else:
                    if not sys.stdin.isatty():
                        raise ValueError("ZIP password requires an interactive console or a private file")
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    password = getpass.getpass("ZIP password: ").encode("utf-8")
                if not password:
                    raise ValueError("Empty password")
            else:
                password = None
            source.seek(0)
            hash_started = time.perf_counter()
            archive_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
            hash_seconds = time.perf_counter() - hash_started
            if expected_archive is not None and archive_sha256 != expected_archive:
                raise ValueError("Saved selection does not match this archive SHA-256")
            if not archive_unchanged(source, original):
                raise ValueError("Archive changed during verification")
            deadline = time.monotonic() + 600
            cancel = Event()

            def scan(data, digest):
                if time.monotonic() >= deadline:
                    return {"status": "timed_out"}
                memory = 2048 * MIB
                if args.workers == 2:
                    available = next(line for line in Path("/proc/meminfo").read_text().splitlines()
                                     if line.startswith("MemAvailable:"))
                    if int(available.split()[1]) < 1024**2:
                        cancel.set()
                        raise RuntimeError("Guest memory reserve reached")
                    if not data.startswith(b"MZ"):
                        memory = 512 * MIB
                runner = ProcessScanner(command=command, memory_bytes=memory)
                try:
                    report = runner.scan(data, cancel, min(deadline, time.monotonic() + 90))
                except ScanStopped as error:
                    return {"status": error.status}
                except ValueError:
                    return {"status": "invalid_input_or_configuration" if include_pdf else "invalid_pe_or_configuration"}
                except RuntimeError:
                    if not runner.healthy:
                        raise
                    return {"status": "worker_error"}
                if report["sha256"] != digest or report["size_bytes"] != len(data):
                    raise ValueError("Scan report identity mismatch")
                return {
                    "verdict": report["verdict"],
                    **({"pe_validation": "failed"} if report.get("file_format") == "invalid_pe" else {}),
                    "engines": {name: {key: engine[key] for key in
                                       ("status", "artifact_version", "engine_version", "elapsed_ms")}
                                for name, engine in report["engines"].items()},
                    "model": {key: report["engines"]["lightgbm"].get(key)
                              for key in ("score", "threshold", "pe_scope")},
                }

            statuses = Counter()
            with args.output.open("x", encoding="utf-8") as output:
                def record(row):
                    output.write(json.dumps(row, allow_nan=False) + "\n")
                    output.flush()

                record({"schema": 1 if len(sizes) == 1 else 2, "archive_sha256": archive_sha256,
                        "archive_hash_seconds": hash_seconds, **({"batch_sizes": sizes} if len(sizes) > 1 else {}),
                        "entries": entries,
                        "files": len(files), "size_limit_exclusions": sum(
                            package.infolist()[i].file_size > MAX_MEMBER for i in files),
                        "isolation": isolation, "role": "development", "labels": "unknown",
                        "seed": None if expected_archive is not None else seed,
                        "sample_indices": indices, "prefix_screen": args.prefix_screen,
                        "include_pdf": include_pdf, "include_other": args.include_other, "workers": args.workers,
                        **({"scan_invalid_pe": True} if args.scan_invalid_pe else {})})
                started = time.perf_counter()
                with closing(scan_sample(package, password, indices, scan, prefix_screen=args.prefix_screen,
                                         include_pdf=include_pdf, include_other=args.include_other,
                                         workers=args.workers, cancel=cancel)) as rows:
                    for row in rows:
                        record(row)
                        statuses[row["status"]] += 1
                        if time.monotonic() >= deadline:
                            break
                stable = archive_unchanged(source, original)
                record({"completed": stable and sum(statuses.values()) == len(indices),
                        "archive_stable": stable, "status_counts": dict(statuses),
                        "batch_seconds": time.perf_counter() - started})


if __name__ == "__main__":
    main()
