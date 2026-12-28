"""Offline course policy with per-algorithm errors and a fuzzy byte budget."""
import hashlib
import time

import ppdeep
import tlsh

from .hashes import HashDatabase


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
