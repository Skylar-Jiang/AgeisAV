"""R19 script features. Inputs are separated markers with no runnable statement order."""
import json
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.course_profiles import yara_dirs
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R19_NAMES

ROOT = Path(__file__).resolve().parents[2] / "rules"


@pytest.fixture(scope="module")
def profile():
    base = ROOT / "yara"
    dirs = yara_dirs(base, "archive2025_candidates")
    engine = load_yara_engine(base, base / "metadata.json", extra_dirs=dirs)
    rules, recipes = static_sigma.load_assets(ROOT / "sigma/archive2025_static")
    meta = json.loads((ROOT / "yara/archive2025_candidates/metadata.json").read_bytes())
    group = [r for r in meta if "/r19-static-review" in r["source"]]
    assert {r["rule_id"] for r in group} == R19_NAMES and len(group) == 7
    assert all(r["reference_label"] == "unknown" and not r["enabled_by_default"] for r in group)
    return engine, ([r for r in rules if r["x_aegisav"]["feature_set"] in R19_NAMES],
                    {n: recipes[n] for n in R19_NAMES})


def check(profile, data, expected):
    engine, assets = profile
    found = engine.scan(data)
    assert found["status"] in ("matched", "no_match")
    assert {r["rule_id"] for r in found["evidence"]} & R19_NAMES == expected
    assert {r["feature_set"] for r in static_sigma.analyze(data, assets)["matches"]} == expected


@pytest.mark.parametrize("name", sorted(R19_NAMES))
def test_every_marker_is_required(profile, name):
    patterns = profile[1][1][name]["patterns"]
    counts = {"assign": 60, "join": 60} if name.endswith("JsSplitArrayEval") else {}
    def build(**override):
        return b"inert\n".join((p["value"].encode() + b"\0") * override.get(k, counts.get(k, 1))
                               for k, p in patterns.items())
    check(profile, build(), {name})
    for key in patterns:
        check(profile, build(**{key: counts.get(key, 1) - 1}), set())
    check(profile, build().ljust(4 * 1024**2 + 1), set())
