"""Detailed recording mixin for scan.Batch. Writes only metadata, never sample bytes."""
from contextlib import ExitStack
import gzip
import hashlib
from itertools import islice
import json
import threading

from reports import utc


def write(stream, record):
    stream.write(json.dumps(record, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n")


class Detailed:
    """Keep worker-specific evidence with the future until the ordered writer consumes it."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = 0
        self.local = threading.local()
        self.lock = threading.Lock()
        self.part = None
        self.files = ExitStack()
        self.trace = self.files.enter_context(gzip.open(
            self.output / "reports.jsonl.gz", "xt", encoding="ascii", compresslevel=3))
        self.locations = self.files.enter_context(gzip.open(
            self.output / "positions.jsonl.gz", "xt", encoding="ascii", compresslevel=3))
        self._observe_scanner()
        self._observe_positions()

    def _observe_scanner(self):
        scan = self.scanner.scan
        view = self.scanner._scan_pdf_view
        run = self.scanner._run_engine

        def observe(raw):
            self.local.result = scan(raw)
            return self.local.result

        def pdf_view(raw, analysis, engines):
            self.local.pdf = {"original": {k: engines[k] for k in ("yara_x", "sigma_static")}, "decoded": {}}
            return view(raw, analysis, engines)

        def capture(name, engine, data, analysis=None):
            result = run(name, engine, data, analysis)
            if getattr(self.local, "pdf", None) is not None:
                self.local.pdf["decoded"][name] = result
                self.local.pdf["decoded_sha256"] = hashlib.sha256(data).hexdigest()
            return result

        self.scanner.scan = observe
        self.scanner._scan_pdf_view = pdf_view
        self.scanner._run_engine = capture

    def _observe_positions(self):
        yara = self.scanner.yara_engine
        matches = yara._matches

        def all_matches(scanner, data, *, walk_manifest):
            for rule, member in matches(scanner, data, walk_manifest=walk_manifest):
                if yara.metadata[rule.identifier].get("rule_kind") in ("analysis_helper", "static_feature"):
                    positions = ([p.identifier, m.offset, m.length] for p in rule.patterns for m in p.matches)
                    chunk = list(islice(positions, 33))
                    if len(chunk) > 32:
                        digest = hashlib.sha256(data).hexdigest()
                        seq = 0
                        while chunk:
                            with self.lock:
                                write(self.locations, dict(input_sha256=digest, rule=rule.identifier,
                                                           member=member, chunk=seq, positions=chunk))
                            seq += 1
                            chunk = list(islice(positions, 1024))
                yield rule, member

        yara._matches = all_matches

    def inspect(self, content, digest):
        self.local.result = None
        self.local.pdf = None
        start = utc()
        values = super().inspect(content, digest)
        return (*values, dict(started=start, finished=utc(), report=self.local.result, pdf_details=self.local.pdf))

    def finish_member(self, member, content, engines, analysis, views, scan_ms, detail, **kw):
        if detail["report"] is None:
            detail["exception_fallback"] = dict(engines=engines, analysis=analysis)
        self.part = detail
        try:
            super().finish_member(member, content, engines, analysis, views, scan_ms, **kw)
        finally:
            self.part = None

    def record(self, path, state, **fields):
        super().record(path, state, **fields)
        self.rows += 1
        write(self.trace, dict(sequence=self.rows, member=path, status=state, profile=self.profile_id,
                               recorded_at=utc(), **(self.part or {}),
                               batch_fields={k: v for k, v in fields.items() if k not in ("engines", "file_analysis")}))
        if self.rows % 64 == 0:
            self.trace.flush()
            self.report.flush()
            with self.lock:
                self.locations.flush()
        if self.rows % 1024 == 0:
            print(utc(), self.archive_name, self.rows, flush=True)

    def status(self, state):
        if state in ("finished", "failed", "archive_read_incomplete", "archive_digest_mismatch", "clamav_unavailable"):
            self.files.close()
        super().status(state)
