import json
from pathlib import Path
import shutil
import pytest
from aegisav import rule_cache
from aegisav.yara_engine import load_yara_engine
from aegisav.behavior import load_rules

ROOT=Path(__file__).resolve().parents[2]

def test_sigma_cache_never_skips_digest_validation(tmp_path,monkeypatch):
    monkeypatch.setenv('AEGISAV_RULE_CACHE','1');rule_cache.clear()
    root=tmp_path/'sigma';shutil.copytree(ROOT/'rules/sigma',root)
    rules=load_rules(root);rules[0]['title']='caller mutation'
    assert load_rules(root)[0]['title']!='caller mutation'
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    p=root/manifest['rules'][0]['file'];p.write_bytes(p.read_bytes()+b'\n# tampered')
    with pytest.raises(ValueError):load_rules(root)

def test_yara_cache_binds_source_and_metadata(monkeypatch):
    monkeypatch.setenv('AEGISAV_RULE_CACHE','1');rule_cache.clear()
    root=ROOT/'rules/yara'
    a=load_yara_engine(root,root/'metadata.json')
    b=load_yara_engine(root,root/'metadata.json')
    assert a.rules is b.rules
    assert a.metadata==b.metadata
    monkeypatch.setenv('AEGISAV_RULE_CACHE','0')
    c=load_yara_engine(root,root/'metadata.json')
    assert c.rules is not a.rules and c.artifact_version==a.artifact_version

def test_cache_is_bounded_and_explicit(monkeypatch):
    for i in range(8):rule_cache.put(rule_cache.SIGMA,i,{'id':i})
    assert len(rule_cache.SIGMA)<=4
    monkeypatch.setenv('AEGISAV_RULE_CACHE','')
    with pytest.raises(ValueError):rule_cache.enabled()
