"""Join encrypted ZIP metadata to completed zip64_pilot JSONL, never open members."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import zipfile

from .plan_archive import partition
from .zip64_pilot import archive_unchanged, inspect_archive


def score(report):
    engines = report["engines"]
    if set(engines) != {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}:
        raise ValueError("Require all five engine records")
    yara = engines["yara_x"]
    own = sorted({hit["rule_id"] for hit in yara.get("evidence", [])
                  if hit.get("rule_origin") in ("course", "project")
                  and not hit.get("informational")})
    if any(not re.fullmatch(r"[a-zA-Z_]\w*", rule) for rule in own):
        raise ValueError("Unexpected rule identifier")
    gaps = sorted(k for k, e in engines.items()
                  if e["status"] not in ("matched", "no_match", "not_applicable"))
    # evidence-or-v1. An observed positive survives abstentions by other engines.
    def alert(names):
        if any(engines[k].get("risk_signal") in ("suspicious", "malicious") for k in names):
            return "alert"
        return "incomplete" if set(names).intersection(gaps) else "no_alert"

    full = alert(engines)
    if (full == "alert") != (report["verdict"] in ("malicious", "suspicious")):
        raise ValueError("Fusion policy mismatch")
    return dict(full=full, without_clamav=alert(engines.keys() - {"clamav"}),
                own_yara="incomplete" if "yara_x" in gaps else "alert" if own else "no_alert",
                rules="|".join(own), gaps="|".join(gaps))


def collect(entries, archive_hash, batches):
    results = {}
    versions = {}
    for folder, log in batches:
        plan = json.loads((folder / "projection-plan.json").read_bytes())
        projection = json.loads((folder / "batch-0.json").read_bytes())
        with log.open(encoding="utf8") as stream:
            header, *rows, end = map(json.loads, stream)
        indices = [i for i in plan["indices"] if i not in plan["out_of_scope"]]
        if (plan["original_archive_sha256"] != archive_hash
                or projection["archive_sha256"] != header["archive_sha256"]
                or not end["completed"] or not end["archive_stable"]
                or header["sample_indices"] != indices or [r["index"] for r in rows] != indices
                or header.get("defer_ml") or header.get("adaptive_ml")):
            raise ValueError("Expected a complete, bound full-mode batch")
        for row in rows:
            i = row["index"]
            if i in results or not 0 <= i < len(entries):
                raise ValueError("Duplicate or invalid member")
            if row["status"] != "completed":
                results[i] = dict(state="failed")
                continue
            if row["size_bytes"] != entries[i].file_size or not re.fullmatch("[a-f0-9]{64}", row["sha256"]):
                raise ValueError("Invalid member metadata")
            report = row["report"]
            for key, engine in report["engines"].items():
                if engine["status"] in ("matched", "no_match"):
                    version = engine["artifact_version"]
                    if not version or versions.setdefault(key, version) != version:
                        raise ValueError("Missing or mixed " + key + " assets")
            results[i] = dict(state="scanned", sha256=row["sha256"], **score(report))
    return results


def main():
    cmd = argparse.ArgumentParser(description=__doc__)
    cmd.add_argument("archive", type=Path)
    cmd.add_argument("output", type=Path)
    cmd.add_argument("--batch", nargs=2, type=Path, action="append", default=[],
                     metavar=("PLAN_DIRECTORY", "PILOT_JSONL"))
    args = cmd.parse_args()
    with args.archive.open("rb") as source:
        original = os.fstat(source.fileno())
        count = inspect_archive(source)
        source.seek(0)
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
        if len(entries) != count or not archive_unchanged(source, original):
            raise ValueError("Archive changed or directory incomplete")
    _, excluded = partition(entries)
    results = collect(entries, digest, args.batch)
    counts = Counter()
    with args.output.open("x", newline="", encoding="utf8") as stream:
        fields = "archive_sha256 index bytes state sha256 full without_clamav own_yara rules gaps sigma"
        writer = csv.DictWriter(stream, fields.split())
        writer.writeheader()
        for i, entry in enumerate(entries):
            default = excluded.get(i, "pending")
            result = results.get(i, dict(state=default))
            writer.writerow(dict(archive_sha256=digest, index=i, bytes=entry.file_size,
                                 sigma="no_log_supplied", **result))
            counts[result["state"]] += 1
            for key in ("full", "without_clamav", "own_yara"):
                if key in result:
                    counts[key + "_" + result[key]] += 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main()
