import json
import re
from pathlib import Path
import pytest
from aegisav.behavior import analyze, evaluate_rule, load_rules
from aegisav.course_profiles import profile, extra_dirs
from aegisav.limits import file_limit, task_limit, request_limit

ROOT=Path(__file__).resolve().parents[2]

def normalize(raw):
    return {'event_id':raw['EventID'], 'provider':'Microsoft-Windows-Sysmon' if raw['Channel']=='Microsoft-Windows-Sysmon/Operational' else 'other', 'fields':{k:str(v) for k,v in raw.items() if k not in ('Channel','EventID')}}

CASES=json.loads((ROOT/'quality/rule_tests.json').read_text(encoding='utf-8'))
RULES={r['id']:r for r in load_rules(rule_profile='course')}
@pytest.mark.parametrize('case,kind,index',[(c,k,i) for c in CASES for k in ('true_positive','true_negative') for i in range(len(c[k]))],ids=None)
def test_course_rule_controls(case,kind,index):
    result=evaluate_rule(RULES[case['id']], normalize(case[kind][index]))
    assert result['status']!='unsupported'
    assert (result['status']=='matched') == (kind=='true_positive')

def test_profiles_and_exact_token():
    assert len(load_rules())==14
    assert len(RULES)==29
    assert len(load_rules(rule_profile='report_candidates'))==41
    case=CASES[0]; event=normalize(case['true_positive'][0]); rule=RULES[case['id']]
    event['fields']['Hashes']+='0'
    assert evaluate_rule(rule,event)['status']=='no_match'
    event['fields']['Hashes']='X'+event['fields']['Hashes'][:-1]
    assert evaluate_rule(rule,event)['status']=='no_match'
    event['fields'].pop('Hashes')
    assert evaluate_rule(rule,event)['status']=='field_incompatible'
    with pytest.raises(ValueError): profile('typo')

def test_end_to_end_pairs():
    rows=[]
    for line in (ROOT/'quality/synthetic_events.jsonl').read_text(encoding='utf-8').splitlines():
        event=json.loads(line)['Event']; sys=event['System']; rows.append(dict(event_id=sys['EventID'], record_id=str(sys['EventRecordID']), computer=sys['Computer'], provider=sys['Provider']['#attributes']['Name'], timestamp=sys['TimeCreated']['#attributes']['SystemTime'], fields=event['EventData']))
    report=analyze(json.dumps({'events':rows}).encode(),rule_profile='course')
    expected=json.loads((ROOT/'quality/e2e_expected.json').read_text(encoding='utf-8'))
    pairs={(m['rule_id'], e) for m in report['matches'] if m['rule_origin']=='course' for e in m['event_ids']}
    assert pairs=={(k,'e'+str(v-1)) for k,v in expected.items()}
    assert report['status']=='incomplete'
    assert report['coverage']['completeness_proven'] is False

def test_yara_declarations_metadata():
    root=ROOT/'rules/yara'; seen=set()
    for p,count in [(root,246),(root/'course',10),(root/'report_candidates',10)]:
        declared=[n for f in p.glob('*.yar') for n in re.findall(r'^\s*rule\s+(\w+)\b',f.read_text(encoding='utf-8'),re.M)]
        meta=[m['rule_id'] for m in json.loads((p/'metadata.json').read_text(encoding='utf-8'))]
        assert len(declared)==len(set(declared))==len(meta)==count
        assert set(declared)==set(meta) and not seen.intersection(meta)
        seen.update(meta)
    assert {f'Course_Identity_Extra{i}' for i in range(1,6)} <= seen
    assert len(seen)==266

def test_budgets(monkeypatch):
    for mode,expected in [('0',(16,32,45)),('1',(48,64,88))]:
        monkeypatch.setenv('AEGISAV_LARGE_FILES',mode)
        assert (file_limit(),task_limit(),request_limit())==tuple(x*1024**2 for x in expected)
        assert request_limit()>=4*((task_limit()+2)//3)
    monkeypatch.setenv('AEGISAV_LARGE_FILES','bad')
    with pytest.raises(ValueError): file_limit()

REPORT_CONTROLS = [
 ('lab03_01_dns',22,{'Image':r'C:\Lab\Lab03-01.exe','QueryName':'www.practicalmalwareanalysis.com'},'QueryName'),
 ('lab03_01_file',11,{'TargetFilename':r'C:\Windows\System32\vmx32to64.exe'},'TargetFilename'),
 ('lab03_01_run',13,{'TargetObject':r'HKLM\Software\Microsoft\Windows\CurrentVersion\Run\VideoDriver','Details':r'C:\Windows\system32\vmx32to64.exe'},'Details'),
 ('lab03_02_service',13,{'TargetObject':r'HKLM\SYSTEM\CurrentControlSet\Services\IPRIP\Parameters\ServiceDll','Details':r'C:\Lab\Lab03-02.dll'},'Details'),
 ('lab03_03_child',1,{'Image':r'C:\Windows\system32\svchost.exe','ParentImage':r'C:\Lab\Lab03-03.exe'},'ParentImage'),
 ('lab03_04_delete_intent',1,{'Image':r'C:\Windows\cmd.exe','ParentImage':r'C:\Lab\Lab03-04.exe','CommandLine':'cmd /c del Lab03-04.exe > NUL'},'CommandLine'),
 ('lab07_01_service',13,{'TargetObject':r'HKLM\SYSTEM\CurrentControlSet\Services\Malservice\ImagePath','Details':r'C:\Lab\Lab07-01.exe'},'Details'),
 ('lab07_03_file',11,{'TargetFilename':r'C:\Windows\System32\kerne132.dll'},'TargetFilename'),
]
@pytest.mark.parametrize('title,eid,fields,key',REPORT_CONTROLS)
def test_report_rule_controls(title,eid,fields,key):
    rule=next(r for r in load_rules(rule_profile='report_candidates') if r['title']==title)
    event=dict(event_id=eid,fields=fields)
    assert evaluate_rule(rule,event)['status']=='matched'
    assert evaluate_rule(rule,dict(event,fields={**fields,key:'benign-control'}))['status']=='no_match'
    assert evaluate_rule(rule,dict(event,fields={k:v for k,v in fields.items() if k!=key}))['status']=='field_incompatible'
    assert evaluate_rule(rule,dict(event,event_id=255))['status']=='not_observed'
