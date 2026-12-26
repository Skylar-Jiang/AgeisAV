"""Inert marker combinations and ablations for the second archive review."""
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R15_NAMES


@pytest.fixture(scope="module")
def assets():
    root = Path(__file__).resolve().parents[2] / "rules"
    base = root / "yara/archive2025_candidates"
    engine = load_yara_engine(base, base / "metadata.json")
    sigma = static_sigma.load_assets(root / "sigma/archive2025_static")
    assert len(R15_NAMES) == 7
    return engine, sigma


def check(assets, data, expected):
    y = assets[0].scan(data)
    assert y["status"] in ("matched", "no_match")
    s = static_sigma.analyze(data, assets[1])
    assert {r["rule_id"] for r in y["evidence"]} & R15_NAMES == expected
    assert {r["feature_set"] for r in s["matches"]} & R15_NAMES == expected


@pytest.mark.parametrize("name", sorted(R15_NAMES))
def test_all_required_markers_and_threshold_boundaries(assets, name):
    recipe = assets[1][1][name]
    pe = name.endswith(("KeyLogLoader", "WininitDownload"))
    pdf = name.endswith("GameGeneratorCluster")
    prefix = b"MZ" if pe else b"%PDF-1.4" if pdf else b"# inert"
    thresholds = {}
    if pdf:
        thresholds = dict(target=2, link=15, action=15, doc=8, term=4, suffix=8)
    if name.endswith("MailboxTimer"):
        thresholds["decode"] = 3
    markers = {k: p["value"] for k, p in recipe["patterns"].items()}
    assert len(markers) >= 4
    for encoding in (("ascii", "utf-16le") if pe else ("ascii",)):
        def inert(reduce=None):
            chunks = [prefix, b" " * 256]
            for key, value in markers.items():
                chunks.extend([value.encode(encoding)] * (thresholds.get(key, 1) - int(key == reduce)))
            return b"\nINERT\n".join(chunks)

        check(assets, inert(), {name})
        for key in markers:
            check(assets, inert(key), set())
        if pe or pdf:
            check(assets, b"X" + inert()[1:], set())
