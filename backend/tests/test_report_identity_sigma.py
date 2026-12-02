import copy
import json
from pathlib import Path
import pytest
from aegisav.behavior import load_rules,evaluate_rule,analyze

ROOT=Path(__file__).resolve().parents[2]
IDENTITIES=json.loads((ROOT/'quality/evidence/report_identities/IDENTITIES.json').read_text(encoding='utf-8'))['identities']

@pytest.mark.parametrize('item',IDENTITIES,ids=lambda i:i['sample'])
def test_exact_identity_not_filename_or_substring(item):
    rule=next(r for r in load_rules(rule_profile='report_candidates') if r['id']==item['rule_id'])
    event={'event_id':item['sysmon_event'],'fields':{'Image':r'C:\renamed\unrelated.exe','ImageLoaded':r'C:\renamed\unrelated.dll','Hashes':'MD5=none;SHA256='+item['sha256'].upper()}}
    assert rule['rule_kind']=='sample_identity'
    assert evaluate_rule(rule,event)['status']=='matched'
    changed=copy.deepcopy(event);changed['fields']['Hashes']='SHA256=0'+item['sha256']
    assert evaluate_rule(rule,changed)['status']=='no_match'
    changed=copy.deepcopy(event);changed['fields']['Hashes']='SHA256='+'0'*64
    assert evaluate_rule(rule,changed)['status']=='no_match'
    changed=copy.deepcopy(event);del changed['fields']['Hashes']
    assert evaluate_rule(rule,changed)['status']=='field_incompatible'
    assert evaluate_rule(rule,dict(event,event_id=11))['status']=='not_observed'

def test_image_load_is_distinct_from_process_identity():
    item=IDENTITIES[0]
    event={'event_id':7,'provider':'Microsoft-Windows-Sysmon','timestamp':'2026-12-01T00:00:00Z','computer':'synthetic.invalid','record_id':'1','fields':{'ProcessGuid':'{fixture}','ProcessId':'42','Image':r'C:\fixture\host.exe','ImageLoaded':r'C:\fixture\renamed.dll','Hashes':'SHA256='+item['sha256']}}
    r=analyze(json.dumps({'events':[event]}).encode(),rule_profile='report_candidates')
    assert r['events'][0]['kind']=='image_load'
    assert any(m['rule_id']==item['rule_id'] for m in r['matches'])
