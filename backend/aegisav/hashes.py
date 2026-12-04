import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path

import ppdeep
import tlsh


@dataclass(frozen=True)
class HashDatabase:
    records: tuple[dict, ...]
    by_sha: dict[str, dict]
    fuzzy_records: tuple[dict, ...]

    @classmethod
    def from_records(cls, records: list[dict]) -> "HashDatabase":
        seen = set()
        for record in records:
            digest = record["sha256"]
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("Invalid SHA-256 digest")
            if digest in seen:
                raise ValueError("Duplicate SHA-256 digest")
            if not record.get("source"):
                raise ValueError("Hash source is required")
            if record.get("verdict") not in {None, "malicious", "benign"}:
                raise ValueError("Invalid hash verdict")
            for field, compare in (("tlsh", tlsh.diff), ("ssdeep", ppdeep.compare)):
                value = record.get(field)
                if value is not None:
                    try:
                        if not isinstance(value, str):
                            raise ValueError()
                        compare(value, value)
                    except (ValueError, AssertionError, TypeError) as exc:
                        raise ValueError(f"Invalid {field} digest") from exc
            seen.add(digest)
        copies = tuple(dict(record) for record in records)
        return cls(copies, {r["sha256"]: r for r in copies},
                   tuple(r for r in copies if r.get("verdict") == "malicious" and
                         (r.get("tlsh") or r.get("ssdeep"))))

    @classmethod
    def from_file(cls, path: Path) -> "HashDatabase":
        records = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(records, list):
            raise ValueError("Hash database must be a JSON list")
        return cls.from_records(records)


def _compute_fuzzy_details(data: bytes, ssdeep_hash=None):
    hashes = {"tlsh": None, "ssdeep": None}
    errors = {}
    try:
        # Bound native conversion memory for each update.
        hasher = tlsh.Tlsh()
        for offset in range(0, len(data), 1024 * 1024):
            hasher.update(data[offset:offset + 1024 * 1024])
        hasher.final()
        hashes["tlsh"] = hasher.hexdigest(ver=1)
    except AssertionError:
        # Short/low entropy inputs may legitimately have no TLSH.
        pass
    except Exception as exc:
        errors["tlsh"] = type(exc).__name__
    try:
        hashes["ssdeep"] = (ssdeep_hash or ppdeep.hash)(data) or None
    except Exception as exc:
        errors["ssdeep"] = type(exc).__name__
    return hashes, errors


def compute_fuzzy(data: bytes, ssdeep_hash=None) -> dict[str, str | None]:
    return _compute_fuzzy_details(data, ssdeep_hash)[0]


def hash_scan(data: bytes, database: HashDatabase, digest: str | None = None, ssdeep_hash=None, *, max_fuzzy_bytes=16 * 1024**2) -> dict:
    exact_started = time.perf_counter()
    digest = digest or hashlib.sha256(data).hexdigest()
    found = database.by_sha.get(digest)
    exact_ms = (time.perf_counter() - exact_started) * 1000
    fuzzy_started = time.perf_counter()
    candidates = []
    fuzzy = {"tlsh": None, "ssdeep": None}
    errors = {}
    reason = None
    status = "no_match"
    if len(data) > max_fuzzy_bytes:
        status, reason = "not_applicable", "fuzzy_byte_budget"
    else:
        fuzzy, errors = _compute_fuzzy_details(data, ssdeep_hash)
        for record in database.fuzzy_records:
            if record["sha256"] == digest:
                continue
            if fuzzy["tlsh"] and record.get("tlsh"):
                try:
                    distance = tlsh.diff(fuzzy["tlsh"], record["tlsh"])
                    if distance <= 40:
                        candidates.append({"sha256": record["sha256"], "source": record["source"], "method": "tlsh", "distance": distance})
                except Exception as exc:
                    errors["tlsh_compare"] = type(exc).__name__
            if fuzzy["ssdeep"] and record.get("ssdeep"):
                try:
                    similarity = ppdeep.compare(fuzzy["ssdeep"], record["ssdeep"])
                    if similarity >= 80:
                        candidates.append({"sha256": record["sha256"], "source": record["source"], "method": "ssdeep", "similarity": similarity})
                except Exception as exc:
                    errors["ssdeep_compare"] = type(exc).__name__
        if candidates:
            status = "matched"
        elif errors:
            status = "partial" if any(fuzzy.values()) else "error"
        elif not any(fuzzy.values()):
            status, reason = "not_applicable", "no_usable_fuzzy_digest"
        if errors:
            reason = "fuzzy_algorithm_error"
    return {
        "sha256": digest,
        "exact": {
            "status": "matched" if found else "no_match",
            "evidence": [found] if found else [],
            "elapsed_ms": exact_ms,
        },
        "fuzzy": {"status": status, "reason": reason, "algorithm_errors": errors, "evidence": candidates,
                  "hashes": fuzzy, "elapsed_ms": (time.perf_counter() - fuzzy_started) * 1000},
    }
