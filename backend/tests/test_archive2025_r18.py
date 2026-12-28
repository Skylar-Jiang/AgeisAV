"""R18 byte-signature checks with inert, non-executable test data."""
import json
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.course_profiles import yara_dirs
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R18_NAMES
from test_archive2025_candidates import inert


ROOT = Path(__file__).resolve().parents[2] / "rules"


@pytest.fixture(scope="module")
def profile():
    base = ROOT / "yara"
    dirs = yara_dirs(base, "archive2025_candidates")
    engine = load_yara_engine(base, base / "metadata.json", extra_dirs=dirs)
    rules, recipes = static_sigma.load_assets(ROOT / "sigma/archive2025_static")
    meta = json.loads((dirs[-1] / "metadata.json").read_bytes())
    group = [r for r in meta if "/r18-static-review" in r["source"]]
    assert {r["rule_id"] for r in group} == R18_NAMES
    assert len(group) == 63
    for entry in group:
        assert entry["reference_label"] == "unknown"
        assert entry["rule_kind"] == "heuristic"
        assert entry["enabled_by_default"] is False
        assert entry["automatic_malware_verdict_allowed"] is False
    return engine, ([r for r in rules if r["x_aegisav"]["feature_set"] in R18_NAMES],
                    {n: recipes[n] for n in R18_NAMES})


def check(profile, data, expected):
    engine, assets = profile
    y = engine.scan(data)
    assert y["status"] in ("matched", "no_match")
    assert {r["rule_id"] for r in y["evidence"]} & R18_NAMES == expected
    s = static_sigma.analyze(data, assets)
    assert {r["feature_set"] for r in s["matches"]} == expected
    assert s["automatic_malware_verdict_allowed"] is False


def header(name):
    if name.startswith("Archive_Feature_ELF"):
        return b"\x7fELF" + bytes(256)
    if name.startswith("Archive_Feature_LNK"):
        return bytes.fromhex("4c00000001140200") + bytes(256)
    assert name.startswith("Archive_Feature_PE")
    return inert((False, [], []))


@pytest.mark.parametrize("name", sorted(R18_NAMES))
def test_every_fragment_is_required(profile, name):
    patterns = profile[1][1][name]["patterns"]
    assert all(p["kind"] == "bytes" for p in patterns.values())
    parts = [bytes.fromhex(p["value"]) for p in patterns.values()]
    assert len(parts) == len(set(parts)) >= 5
    assert all(len(p) == 20 for p in parts)
    prefix = header(name)
    separator = b"\0inert\0" * 16
    data = prefix + separator.join(parts)
    check(profile, data, {name})
    check(profile, data.ljust(1024 * 1024 + 1), {name})
    check(profile, b"\0" + data[1:], set())
    for i in range(len(parts)):
        check(profile, prefix + separator.join(parts[:i] + parts[i+1:]), set())


def test_no_rule_matches_only_shared_fragments(profile):
    from collections import Counter

    patterns = [r["patterns"] for r in profile[1][1].values()]
    freq = Counter(p["value"] for group in patterns for p in group.values())
    for group in patterns:
        assert sum(freq[p["value"]] == 1 for p in group.values()) >= 3
    shared = b"\0inert\0".join(bytes.fromhex(k) for k, n in freq.items() if n > 1)
    for prefix in {header(n) for n in R18_NAMES}:
        check(profile, prefix + shared, set())

def test_course_prefilter_preserves_all_r18_pairs(profile):
    from aegisav.course_static_sigma import CourseSigma
    fast = CourseSigma()
    for name in sorted(R18_NAMES):
        parts = [bytes.fromhex(p["value"]) for p in profile[1][1][name]["patterns"].values()]
        data = header(name) + (b"\0inert\0" * 16).join(parts)
        assert name in {r["feature_set"] for r in fast.matches(data)}
        assert name not in {r["feature_set"] for r in fast.matches(data[:-20])}
