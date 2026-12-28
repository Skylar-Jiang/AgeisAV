"""YARA-X 1.20 must not hide a string in one rule because another rule has an unmet bound."""
import json
import re

import pytest
import yara_x

from aegisav.yara_engine import independent_conditions, load_yara_engine

SHARED = '$a = "shared marker text"'
DATA = b"x shared marker text y"


def found(source):
    return {r.identifier for r in yara_x.Scanner(yara_x.compile(source)).scan(DATA).matching_rules}


@pytest.mark.parametrize("bound", [
    "filesize > 1000", "filesize < 5", "filesize >= 1KB and filesize <= 2KB", "uint16(0) == 0x5A4D",
    "uint32be(0) == 1", "uint32(uint32(0x3C)) == 0x4550", "$h at 0", "$h at 0x00"])
def test_unmet_bound_does_not_hide_a_shared_string(bound):
    first = 'rule First { strings: $h = "%%PDF-" %s condition: %s and $a and ($h or true) }\n' % (SHARED, bound)
    second = "rule Second { strings: %s condition: $a }\n" % SHARED
    assert found(independent_conditions(first + second)) == {"Second"}


def test_literals_comments_and_other_positions_are_untouched():
    source = """rule Keep {
        // filesize uint16(0) at 0
        strings: $a = "filesize uint16(0) at 0" $b = /filesize at 0\\/x/ $filesize = "q"
        condition: $a at 0x10 or $b at 01 or #filesize > 1 or $a at 0 + 1
    }"""
    assert independent_conditions(source) == source


@pytest.mark.parametrize("condition,data,expected", [
    ("$a at 0", b"abc", True), ("$a at 0", b"xabc", False),
    ("filesize - uint8(0) == 2 and $a", b"\x04abc1", False), ("filesize - uint8(0) == 2 and $a", b"\x04abc12", True),
    ("uint8(0) & 4 == 4 and $a", b"\x04abc", True), ("$a in (filesize-3..filesize)", b"zzabc", True)])
def test_values_are_unchanged(condition, data, expected):
    source = 'rule A { strings: $a = "abc" condition: %s }' % condition
    for text in (source, independent_conditions(source)):
        assert bool(yara_x.Scanner(yara_x.compile(text)).scan(data).matching_rules) is expected


def test_loaded_pack_uses_independent_conditions(tmp_path):
    (tmp_path / "a.yar").write_text(
        'rule Test_Bound_First { strings: %s condition: uint16(0) == 0x5A4D and $a }\n'
        'rule Test_Bound_Second { strings: %s condition: $a }\n' % (SHARED, SHARED))
    fields = ("description", "author", "source", "version", "confidence", "scope")
    (tmp_path / "metadata.json").write_text(json.dumps([
        {"rule_id": "Test_Bound_" + name, "family": "Test", "feature_type": "Bound", **dict.fromkeys(fields, "x")}
        for name in ("First", "Second")]))
    engine = load_yara_engine(tmp_path, tmp_path / "metadata.json")
    assert [e["rule_id"] for e in engine.scan(DATA)["evidence"]] == ["Test_Bound_Second"]
