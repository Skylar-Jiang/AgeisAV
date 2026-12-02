"""Compilation/fixture acceptance tests; no actual malware file is executed or synthesized."""
from pathlib import Path
import json
import pytest
from aegisav.course_profiles import extra_dirs
from aegisav.yara_engine import load_yara_engine
ROOT=Path(__file__).resolve().parents[2]/'rules/yara'
@pytest.mark.parametrize('profile', ['public','course','report_candidates'])
def test_loaded_ids_and_harmless_negative(profile, pe_bytes):
    dirs=(ROOT,*extra_dirs(ROOT,profile))
    expected={r['rule_id'] for d in dirs for r in json.loads((d/'metadata.json').read_text(encoding='utf-8'))}
    engine=load_yara_engine(ROOT,ROOT/'metadata.json',extra_dirs=extra_dirs(ROOT,profile))
    assert set(engine.metadata)==expected
    assert engine.scan(pe_bytes)['status']=='no_match'
    assert not any(e['rule_id'].startswith('Course_Identity_') for e in engine.scan(pe_bytes)['evidence'])
