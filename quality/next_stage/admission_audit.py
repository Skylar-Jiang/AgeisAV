"""Audit pinned, quarantined rule inventory and existing screening records.
No sample access, rule execution, compilation, or activation. Historical screening
is evidence of the recorded run only, not a new scan or admission decision.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re

HEX = re.compile(r"[0-9a-f]{64}\Z")
REV = re.compile(r"[0-9a-f]{40}\Z")
KINDS = {"yara", "sigma"}


from audit_support import bounded, digest, read_json, require, within, yara_declarations, MAX_RULE
import yaml


def source_ids(data, kind):
    if kind == 'yara':
        return yara_declarations(data)
    doc = yaml.safe_load(data)
    require(isinstance(doc, dict) and isinstance(doc.get('id'), str) and doc['id'], 'Missing source Sigma ID')
    return [doc['id']], []


def candidate_path(root, value, kind):
    require(isinstance(value, str) and "\\" not in value, "invalid path")
    p = PurePosixPath(value)
    require(p.as_posix() == value and len(p.parts) == 4 and
            p.parts[:3] == ("quality", "public_candidates", kind) and
            p.suffix in ({".yar", ".yara"} if kind == "yara" else {".yml", ".yaml"}),
            f"invalid candidate path: {value}")
    return within(root, value)


def audit(root, inventory, screening):
    require(inventory.get("schema") == 1 and inventory.get("enabled") is False and
            screening.get("schema") == 1 and screening.get("default_activation") is False,
            "unsupported schema or non-quarantined input")
    require(type(screening.get("real_malware_scans")) is int and screening["real_malware_scans"] == 0,
            "only recorded non-malware screening is supported")
    sources = set()
    for s in inventory["sources"]:
        require(isinstance(s["commit"],str) and isinstance(s["archive_sha256"],str) and REV.fullmatch(s["commit"]) and HEX.fullmatch(s["archive_sha256"]), "invalid source pin")
        require(re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", s["repository"]) is not None, "unexpected source repository")
        pin = (s["repository"], s["commit"])
        require(pin not in sources, "duplicate source pin")
        sources.add(pin)
    by_path = {}
    for row in screening["records"]:
        p = row["path"]
        require(p not in by_path, f"duplicate screening row: {p}")
        by_path[p] = row
    seen_paths, seen_ids, seen_hashes = set(), set(), set()
    files, rules = [], []
    for row in inventory["candidates"]:
        kind, p = row["kind"], row["path"]
        require(kind in KINDS and p not in seen_paths, f"duplicate or invalid candidate: {p}")
        seen_paths.add(p)
        f = candidate_path(root, p, kind)
        data = bounded(f, MAX_RULE)
        h = row["sha256"]
        require(HEX.fullmatch(h) and hashlib.sha256(data).hexdigest() == h, f"candidate digest mismatch: {p}")
        require((kind, h) not in seen_hashes, f"duplicate candidate bytes: {p}")
        seen_hashes.add((kind,h))
        require(row["enabled"] is False and isinstance(row["license"], str) and row["license"].strip(), "missing license or enabled candidate")
        up = PurePosixPath(row['upstream_path'])
        require(not up.is_absolute() and '..' not in up.parts and '\\' not in row['upstream_path'] and ':' not in row['upstream_path'] and up.as_posix()==row['upstream_path'], 'Unsafe upstream path')
        require(any(row["commit"] == rev and row["source"] == repo + "/blob/" + rev + "/" + row["upstream_path"] for repo, rev in sources), f"unbound source: {p}")
        ids = row["rule_ids"]
        require(isinstance(ids, list) and ids and type(row["rule_count"]) is int and row["rule_count"] == len(ids), f"invalid declaration count: {p}")
        for rid in ids:
            require(isinstance(rid, str) and rid and (kind, rid) not in seen_ids, f"duplicate rule identifier: {rid}")
            seen_ids.add((kind,rid))
        declared, helpers = source_ids(data, kind)
        listed_helpers = row.get('helper_ids', [])
        require(isinstance(listed_helpers, list) and all(isinstance(x,str) for x in listed_helpers) and len(listed_helpers)==len(set(listed_helpers)), 'Invalid helper declarations')
        require(set(ids)==set(declared) and set(listed_helpers)==set(helpers), f"Source declaration mismatch: {p}")
        s = by_path.get(p)
        require(s is not None and s["sha256"] == h and s["kind"] == kind and s["enabled"] is False and s["real_positive_validation"] is False, f"unbound screening: {p}")
        require(s["status"] in {"screened_only", "not_admitted"}, f"unexpected status: {p}")
        ms = s["elapsed_ms"]
        require(type(ms) in (float,int) and math.isfinite(ms) and ms >= 0, f"invalid elapsed: {p}")
        matched, negative_hits, negative_hashes = set(), set(), set()
        controls = []
        if s["status"] == "screened_only" and kind == "yara":
            controls = s["negative_controls"]
            for control in controls:
                sha = control["sha256"]
                require(HEX.fullmatch(sha) and sha not in negative_hashes, f"duplicate/invalid control: {p}")
                negative_hashes.add(sha)
                hits = set(control["matching_rule_ids"])
                require(hits <= set(ids) | set(row.get("helper_ids", [])), f"unknown negative match: {p}")
                negative_hits.update(hits & set(ids))
            w = s["synthetic_literal_witness"]
            require(HEX.fullmatch(w["sha256"]), f"invalid witness digest: {p}")
            hits = set(w["matching_rule_ids"])
            require(hits <= set(ids) | set(row.get("helper_ids", [])), f"unknown witness match: {p}")
            matched = hits & set(ids)
        elif s["status"] == "screened_only":
            require(len(ids) == 1, f"ambiguous Sigma witness: {p}")
            observed = any(w["status"] == "matched" for w in s["synthetic_selector_witnesses"])
            require(s["positive_witness_found"] is observed, f"contradictory Sigma witness: {p}")
            if observed:
                matched = set(ids)
        files.append({"path":p,"kind":kind,"sha256":h,"status":s["status"],"elapsed_ms":ms,"reason":s.get("reason"),"negative_control_count":len(negative_hashes),"source_declarations_verified":True})
        for rid in ids:
            blockers = ["individual_license_and_scope_review", "independent_real_positive_evidence", "representative_negative_evidence", "end_to_end_performance", "explicit_admission_approval"]
            if s["status"] != "screened_only":
                blockers.append("screening_failure")
            elif rid not in matched:
                blockers.append("no_synthetic_positive_observed")
            if kind == 'yara' and s['status'] == 'screened_only' and not negative_hashes:
                blockers.append('missing_recorded_negative_controls')
            if rid in negative_hits:
                blockers.append("narrow_negative_control_hit")
            if kind == "sigma" and s["status"] == "screened_only":
                if s["wrong_event_control"] != "not_observed" or s["missing_field_control"] != "field_incompatible":
                    blockers.append("event_or_missing_field_control_review")
            rules.append({"kind":kind,"rule_id":rid,"path":p,"sha256":h,"screening_status":s["status"],"synthetic_positive_observed":rid in matched,"narrow_negative_hit":rid in negative_hits,"negative_control_count":len(negative_hashes),"blockers":blockers,"admitted":False})
    require(seen_paths == set(by_path), "screening and inventory path sets differ")
    summary = {}
    for kind in sorted(KINDS):
        rr = [r for r in rules if r["kind"] == kind]
        ff = [f for f in files if f["kind"] == kind]
        summary[kind] = {"files":len(ff),"declarations":len(rr),"screened_files":sum(f["status"] == "screened_only" for f in ff),"screened_declarations":sum(r["screening_status"] == "screened_only" for r in rr),"failed_files":sum(f["status"] == "not_admitted" for f in ff),"failed_declarations":sum(r["screening_status"] == "not_admitted" for r in rr),"synthetic_positive_declarations":sum(r["synthetic_positive_observed"] for r in rr),"narrow_negative_hit_declarations":sum(r["narrow_negative_hit"] for r in rr),"admitted":0,"blocker_counts":dict(Counter(b for r in rr for b in r["blockers"]))}
    return {"schema":1,"evidence_type":"audit_of_existing_screening_not_new_scan","new_scans":0,"activation":False,"source_declarations_verified":True,"negative_control_identity":"recorded_digests_only_not_original_bytes","summary":summary,"files":files,"rules":rules}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    ip = a.root / "quality/public_candidates/INVENTORY.json"
    sp = a.root / "quality/evidence/next_stage/public_screening.json"
    result = audit(a.root, read_json(ip), read_json(sp))
    result["input_digests"] = {"inventory":digest(ip),"screening":digest(sp)}
    with a.output.open("x",encoding="utf-8") as f:
        json.dump(result,f,ensure_ascii=False,indent=2,allow_nan=False)
        f.write("\n")
    print(json.dumps(result["summary"],ensure_ascii=False))


if __name__ == "__main__":
    main()
