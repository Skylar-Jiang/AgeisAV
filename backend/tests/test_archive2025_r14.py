"""Synthetic strings only. No rendered documents, payloads or network access."""
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.course_profiles import yara_dirs
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R14_NAMES


@pytest.fixture(scope="module")
def assets():
    root = Path(__file__).resolve().parents[2] / "rules"
    base = root / "yara/archive2025_candidates"
    engine = load_yara_engine(base, base / "metadata.json")
    assert len(engine.metadata) == 192
    return engine, static_sigma.load_assets(root / "sigma/archive2025_static")


def check(assets, data, expected=None):
    wanted = {"Archive_Feature_" + expected} if expected else set()
    y = assets[0].scan(data)
    s = static_sigma.analyze(data, assets[1])
    assert y["status"] in ("matched", "no_match")
    assert {e["rule_id"] for e in y["evidence"]} & R14_NAMES == wanted
    assert {e["feature_set"] for e in s["matches"]} & R14_NAMES == wanted


def pdf(targets, count=10):
    actions = [b"/Subtype /Link /S /URI /URI (" + url + b")"
               for url in targets + [b"https://example.invalid/manual"] * (count - len(targets))]
    return b"%PDF-1.4\n/Subtype /Image\n" + b"\n".join(actions)


@pytest.mark.parametrize("route,expected", [
    (b"pbw?utm_term=", "PdfPbwMirrorLinks"),
    (b"123?utm_term=", "PdfNumericMirrorLinks"),
    (b"aws?utm_term=", "PdfNumericMirrorLinks"),
    (b"award?keyword=", "PdfAwardMirrorLinks"),
    (b"wix?keyword=", "PdfAwardMirrorLinks"),
])
def test_mirrors_require_route_diversity_and_structure(assets, route, expected):
    targets = [b"https://inert.ru/" + route, b"https://a.pbworks.com/f/",
               b"https://b.weebly.com/uploads/"]
    raw = pdf(targets)
    check(assets, raw, expected)
    check(assets, pdf(targets, 9))
    check(assets, pdf(targets[:2] + [targets[1]]))
    for key in (b"%PDF-", b"/Subtype /Image", b"/Subtype /Link", b"/S /URI", b".ru/", route):
        check(assets, raw.replace(key, b"absent"))


def test_wix_storage_requires_repetition_and_secondary_mirror(assets):
    route = b"https://inert.ru/wix?keyword=example"
    mirror = b"https://a.weebly.com/uploads/inert.pdf"
    storage = [b"https://s3.amazonaws.com/inert/" + bytes([i]) for i in range(65, 68)]
    check(assets, pdf([route, mirror] + storage), "PdfAwardMirrorLinks")
    check(assets, pdf([route, mirror] + storage[:2]))
    check(assets, pdf([route] + storage))
    check(assets, pdf([mirror] + storage))


@pytest.mark.parametrize("scheme", [b"http", b"https"])
def test_game_link_cluster_requires_two_ids_and_repetition(assets, scheme):
    app = scheme + b"://netcdn.xyz/app/479516143/inert"
    targets = [app, app, b"https://example.invalid/_GM431946152.pdf",
               b"https://example.invalid/_GM479516143.pdf"]
    check(assets, pdf(targets), "PdfGameRewardLinks")
    check(assets, pdf(targets[1:]))
    check(assets, pdf(targets[1:] + [b"https://netcdn.xyz/manual.pdf"]))
    check(assets, pdf(targets[:-1] + [targets[2]]))
    check(assets, pdf(targets).replace(b"netcdn.xyz", b"example.invalid"))
    check(assets, pdf(targets, 9))


def test_account_artifacts_require_full_context(assets):
    markers = [b"discordapp.com/api/v6/users/@me/billing/payment-sources",
               b"discordapp.com/api/v6/users/@me/relationships", b"discord.com/api/webhooks/",
               b"headers=getheaders(token)", b"wmic csproduct get uuid", b"urlopen(Request("]
    raw = b" " * 256 + b"\n".join(markers)
    check(assets, raw, "DiscordAccountWebhookScript")
    for marker in markers:
        check(assets, raw.replace(marker, b""))


def test_combined_profile_preserves_independent_pdf_size_bounds(assets):
    base = Path(__file__).resolve().parents[2] / "rules/yara"
    engine = load_yara_engine(base, base / "metadata.json",
                              extra_dirs=yara_dirs(base, "archive2025_candidates"))
    for path, expected in [(b"pbw?utm_term=", "PdfPbwMirrorLinks"),
                           (b"award?keyword=", "PdfAwardMirrorLinks")]:
        urls = [b"https://inert.ru/" + path, b"https://a.weebly.com/uploads/",
                b"https://uploads.strikinglycdn.com/files/"]
        for size in (2**20, 2**20 + 1):
            check((engine, assets[1]), pdf(urls, 27).ljust(size), expected)
            check((engine, assets[1]), pdf(urls, 9).ljust(size))
