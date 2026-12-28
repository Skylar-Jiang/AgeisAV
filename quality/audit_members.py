"""Audit exported JSONL metadata only; no access to sample bytes or networks."""
import argparse
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

ENGINES = ("sha256", "fuzzy", "yara_x", "clamav", "lightgbm", "sigma_static")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def audit(path, reference=None):
    states, routes, statuses, matches, sigs = Counter(), Counter(), {}, Counter(), Counter()
    statuses = {name: Counter() for name in ENGINES}
    identities = {}
    fusion, features, unique, profiles = Counter(), Counter(), Counter(), Counter()
    latencies = []
    malformed, valid_rows, missing_identity, reused, fresh = 0, 0, 0, 0, 0
    report_sha = hashlib.sha256()
    ends_newline = True
    with Path(path).open("rb") as stream:
        for line in stream:
            report_sha.update(line)
            ends_newline = line.endswith(b"\n")
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("row not object")
            except (ValueError, UnicodeError):
                malformed += 1
                continue
            valid_rows += 1
            state = str(row.get("status", "missing"))
            states[state] += 1
            if state != "member_processed":
                continue
            routes[str(row.get("aegisav", "missing"))] += 1
            reused += int(row.get("reused") is True)
            fresh += int(row.get("reused") is not True)
            profiles[str(row.get("profile_id", "unknown"))] += 1
            duration = row.get("scan_ms")
            if not row.get("reused") and isinstance(duration, (int, float)) and math.isfinite(duration) and duration >= 0:
                latencies.append(duration)
            decisions = row.get("fusion") if isinstance(row.get("fusion"), dict) else {}
            for mode in ("full", "without_clamav"):
                fusion[f"{mode}_{decisions.get(mode, 'unknown')}"] += 1
            flags = row.get("feature_review") if isinstance(row.get("feature_review"), dict) else {}
            for flag in ("own_yara", "candidate_yara", "yara_feature", "sigma_feature", "feature_union"):
                features[flag] += int(flags.get(flag) is True)
            items = row.get("engines")
            if not isinstance(items, dict):
                items = {}
            positive, raw = [], []
            for name in ENGINES:
                engine = items.get(name)
                status = engine.get("status", "missing") if isinstance(engine, dict) else "absent"
                statuses[name][str(status)] += 1
                if status == "matched":
                    raw.append(name)
                if (name != "sigma_static" and isinstance(engine, dict)
                        and engine.get("risk_signal") in ("malicious", "suspicious")):
                    positive.append(name)
            if len(positive) == 1:
                unique[positive[0]] += 1
            matches["+".join(raw) if raw else "no_engine_match"] += 1
            digest = row.get("sha256")
            if isinstance(digest, str) and DIGEST.fullmatch(digest):
                # Historical reports lack fusion evidence. Keep those identities unknown.
                bit = {"alert": 1, "no_alert": 2}.get(decisions.get("full"), 0)
                identities[digest] = identities.get(digest, 0) | bit
            else:
                missing_identity += 1
            clam = items.get("clamav", {})
            if isinstance(clam, dict) and clam.get("status") == "matched":
                for evidence in clam.get("evidence", []):
                    if isinstance(evidence, str):
                        sigs[evidence[:200]] += 1
    checksum = report_sha.hexdigest()
    expected = (reference or {}).get("source_report_sha256") or (reference or {}).get("report_sha256")
    latencies.sort()
    return {
        "profile_counts": dict(profiles), "mixed_profiles": len(profiles) > 1,
        "fusion_counts": dict(fusion), "feature_files": dict(features),
        "sole_positive_engine": dict(unique),
        "fresh_leaf_scan_ms": {"count": len(latencies), **{
            f"p{q}": latencies[math.ceil(len(latencies)*q/100)-1] if latencies else None for q in (50, 95)}},
        "kind": "historical_report_metadata_audit",
        "report_bytes": Path(path).stat().st_size, "report_sha256": checksum,
        "reference_report_sha256": expected,
        "matches_reference_report_digest": checksum == expected if expected else None,
        "last_line_terminated": ends_newline, "malformed_lines": malformed,
        "valid_rows": valid_rows, "status_counts": dict(states),
        "fresh_member_records": fresh, "reused_member_records": reused,
        "member_routes": dict(routes), "engine_statuses": {k: dict(v) for k,v in statuses.items()},
        "match_combinations": dict(matches),
        "unique_valid_sha256": len(identities), "duplicate_occurrences": states["member_processed"]-missing_identity-len(identities),
        "invalid_or_missing_sha256": missing_identity,
        "unique_sha256_with_any_alert": sum(bool(v & 1) for v in identities.values()),
        "unique_sha256_without_fusion_decision": sum(v == 0 for v in identities.values()),
        "unique_sha256_with_both_alert_and_no_alert_records": sum(v == 3 for v in identities.values()),
        "top_clamav_signatures": sigs.most_common(30),
        "reference_member_records": (reference or {}).get("counts", {}).get("member_processed"),
        "independent_truth_labels_present": False,
        "actual_rescans_performed": 0,
        "interpretation": "Counts describe historical records, not new scans, detection rates or independent labels."
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("--reference", type=Path)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    ref = json.loads(a.reference.read_text(encoding="utf-8")) if a.reference else None
    report = audit(a.report, ref)
    with a.output.open("x", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
