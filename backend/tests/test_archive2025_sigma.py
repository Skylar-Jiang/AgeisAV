"""Inert headers and synthetic call records; no sample execution or live calls."""
import copy
import json
from pathlib import Path
import struct
import pytest
from aegisav import static_sigma, runtime_sigma
from test_archive2025_candidates import CASES, inert, hits
from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture(scope='module')
def paired():
    p=ROOT/'rules/yara/archive2025_candidates'
    return (load_yara_engine(p,p/'metadata.json'),
            static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static'))

def both(paired,raw):
    yara,assets=paired
    y=hits(yara,raw)
    result=static_sigma.analyze(raw,assets)
    s={r['feature_set'] for r in result['matches']}
    assert y==s
    assert result['runtime_behavior_observed'] is False
    assert result['automatic_malware_verdict_allowed'] is False
    return s

@pytest.mark.parametrize('name',CASES)
def test_named_imports_and_32_64_bit_literals_match_independently(paired,name):
    case=CASES[name]
    assert both(paired,inert(case))=={name}
    assert not both(paired,inert(case,markers=[]))
    for dll,names in case[2]:
        for api in names:assert name not in both(paired,inert(case,omit_import=api))
    if name!='Archive_Feature_ObfuscatedServiceDropper':
        assert both(paired,inert(case,wide=True))=={name}

def test_static_extractor_does_not_call_yara(paired,monkeypatch):
    monkeypatch.setattr('aegisav.yara_engine.YaraEngine.scan',lambda *a,**kw:pytest.fail('YARA must not produce Sigma events'))
    result=static_sigma.analyze(inert(CASES['Archive_Feature_LoaderRepacker']),paired[1])
    assert len(result['matches'])==1

@pytest.mark.parametrize('offset,fmt,value',[(0x3c,'<I',0xffffffff),(0x94,'<H',0),(0x98,'<H',0),(0x86,'<H',500)])
def test_malformed_pe_bounds_do_not_produce_features(paired,offset,fmt,value):
    raw=bytearray(inert(CASES['Archive_Feature_VuwPackedPE']))
    struct.pack_into(fmt,raw,offset,value)
    assert not static_sigma.analyze(bytes(raw),paired[1])['matches']

def test_machine_guard_is_not_just_an_mz_header(paired):
    name='Archive_Feature_VuwPackedPE';raw=bytearray(inert(CASES[name]))
    struct.pack_into('<H',raw,0x84,0x8664)
    assert not both(paired,bytes(raw))

def test_named_lookup_respects_dll_and_function_spelling():
    raw=inert(CASES['Archive_Feature_VuwPackedPE'])
    assert static_sigma._ordinal(raw,'kernel32.DLL','CreateNamedPipeA')
    assert not static_sigma._ordinal(raw,'OTHER.dll','CreateNamedPipeA')
    assert not static_sigma._ordinal(raw,'KERNEL32.dll','createnamedpipea')
    assert not static_sigma._ordinal(raw,'KERNEL32.dll',-1)
    assert not static_sigma._ordinal(raw,'KERNEL32.dll','A'*600)

def wire(processes):
    return json.dumps({'schema':'aegisav-runtime-v1','processes':processes}).encode()

@pytest.fixture(scope='module')
def api_rules():
    return runtime_sigma.load_rules(ROOT/'rules/sigma/archive2025_runtime')

@pytest.mark.parametrize('name',CASES)
def test_actual_call_schema_and_every_required_call(api_rules,name):
    rule=next(r for r in api_rules if r['x_aegisav']['paired_static_feature_set']==name)
    apis=[v.strip('|') for v in rule['detection']['selection_apis']['ApiNames|contains|all']]
    calls=[{'api':api,'arguments':{}} for api in apis]
    def analyze(c):return runtime_sigma.analyze(wire([{'calls':c}]),[rule])
    result=analyze(calls);assert result['matches']
    assert result['input_authenticity_verified'] is False and result['sequence_order_verified'] is False
    for i in range(len(calls)):assert not analyze(calls[:i]+calls[i+1:])['matches']
    assert not runtime_sigma.analyze(wire([{'calls':calls[:2]},{'calls':calls[2:]}]),[rule])['matches']
    assert runtime_sigma.analyze(wire([{'calls':[]}]),[rule])['status']=='not_observed'
    assert rule['x_aegisav']['validation']=='unvalidated_on_real_sample_telemetry'
    assert rule['x_aegisav']['basis']=='static_import_capability_candidate_only'

def test_imports_are_not_runtime_trace_and_assets_are_integrity_checked(api_rules,tmp_path):
    with pytest.raises(ValueError,match='static imports'):
        runtime_sigma.analyze(b'{"imports":["CreateServiceW"]}',api_rules)
    root=ROOT/'rules/sigma/archive2025_static'
    import shutil
    shutil.copytree(root,tmp_path/'assets')
    path=next((tmp_path/'assets').glob('*.yml'));path.write_bytes(path.read_bytes()+b'\n# changed\n')
    with pytest.raises(ValueError,match='integrity'):
        static_sigma.load_assets(tmp_path/'assets')

def test_cli_explicit_profile_counts(capsys):
    from aegisav.course_sigma_cli import main
    assert main(['--profile','archive2025_candidates','validate'])==0
    result=json.loads(capsys.readouterr().out)
    assert result['static_sigma_rules']==171 and result['runtime_sigma_rules']==93
    assert result['web_sigma_rules']==21
    assert result['sysmon_sigma_rules']==81 and result['real_sample_validation']=='not_performed'
