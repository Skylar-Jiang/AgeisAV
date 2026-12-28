"""Runs only with the pinned actual YARA-X dependency."""
from pathlib import Path
import pytest

def test_generic_candidate_pack_compiles_and_matches_inert_fixtures():
    pytest.importorskip("yara_x")
    from aegisav.yara_engine import load_yara_engine
    folder = Path(__file__).resolve().parents[2] / "rules/yara_generic_candidates"
    engine = load_yara_engine(folder, folder / "metadata.json")
    fixtures = [
        ("PDF_Content_ActiveJavaScript", b"%PDF-1.7\n<< /OpenAction /JavaScript /JS >>"),
        ("PDF_Content_ActiveLaunch", b"%PDF-1.7\n<< /AA /Launch >>"),
        ("PDF_Content_EmbeddedLaunch", b"%PDF-1.7\n<< /EmbeddedFile /Launch >>"),
        ("HTML_Content_HiddenFrame", b'<html><iframe src="https://example.invalid" style="display:none"></iframe>'),
        ("Script_Content_EncodedEvaluation", b"#!/bin/sh\n# marker: eval( FromBase64String("),
    ]
    for identity, data in fixtures:
        result = engine.scan(data)
        assert identity in {row["rule_id"] for row in result["evidence"]}
    for data in (b"ordinary text", b"%PDF-1.7\n<< /URI >>", b"<html><iframe></iframe>", b"#!/bin/sh\n# harmless"):
        assert engine.scan(data)["status"] == "no_match"
