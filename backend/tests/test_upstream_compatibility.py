"""Cross-version compatibility on inert JSON descriptions; no command execution."""
import json
from pathlib import Path

import pytest

from aegisav.behavior import analyze, evaluate_rule, load_rules, rule_event_ids

ROOT=Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('event_id,fields,field,negative', [
    (1, dict(Image=r'C:\Windows\System32\bitsadmin.exe', CommandLine='fixture /transfer example'),
     'CommandLine', 'fixture /list'),
    (11, dict(Image=r'C:\Apps\outlook.exe', TargetFilename=r'C:\Temp\fixture.docm'),
     'TargetFilename', r'C:\Temp\fixture.docx'),
    (13, dict(TargetObject=r'HKU\Fixture\Software\Microsoft\Windows Script\Settings\AmsiEnable',
              Details='DWORD (0x00000000)'), 'Details', 'DWORD (0x00000001)'),
])
def test_sigma_candidate_evidence_and_controls(event_id, fields, field, negative):
    events = [dict(event_id=event_id, provider='Microsoft-Windows-Sysmon', fields=value)
              for value in (fields, {**fields, field: negative},
                            {k: v for k, v in fields.items() if k != field})]
    data = json.dumps({'events': events}).encode()
    report = analyze(data, rule_profile='report_candidates')
    hit, = [r for r in report['matches'] if r['origin'] == 'upstream' and
            r['rule_origin'] == 'report_candidates']
    assert hit['event_ids'] == ['e0']
    assert hit['event_statuses'] == {'matched': 1, 'no_match': 1, 'field_incompatible': 1}
    assert hit['license'] == 'DRL-1.1' and hit['author'] and 'github.com/SigmaHQ/sigma/' in hit['source']
    assert all(r['rule_id'] != hit['rule_id'] for r in analyze(data, rule_profile='course')['rules'])


@pytest.mark.parametrize('profile,count', [('public',23),('course',38),('report_candidates',53)])
def test_profiles_retain_upstream_project_and_local_provenance(profile,count):
    rules=load_rules(rule_profile=profile)
    assert len(rules)==count==len({r['id'] for r in rules})
    assert sum(r['origin']=='project' for r in rules)==21
    assert sum(r['rule_origin']=='public' for r in rules)==23
    assert sum(r['rule_origin']=='course' for r in rules)==(15 if profile!='public' else 0)
    assert sum(r['rule_origin']=='report_candidates' for r in rules)==(15 if profile=='report_candidates' else 0)


@pytest.mark.parametrize('profile', ['public','course','report_candidates'])
def test_new_project_signals_survive_all_profiles(profile):
    data=(ROOT/'backend/tests/fixtures/sysmon_coverage_synthetic.json').read_bytes()
    reference=analyze(data,rule_profile='public')
    report=analyze(data,rule_profile=profile)
    old_pairs={(r['rule_id'],tuple(r['event_ids'])) for r in reference['matches']}
    new_pairs={(r['rule_id'],tuple(r['event_ids'])) for r in report['matches'] if r['rule_origin']=='public'}
    assert old_pairs==new_pairs and len(old_pairs)==3
    assert report['parser_version']=='sysmon-offline-v4' and report['rule_profile']==profile
    assert report['coverage']['project_rule_count']==21
    assert all('applicable_event_ids' in r and 'evaluated_events' in r for r in report['rules'])


def test_report_identity_and_dns_survive_v2_routing():
    rules=load_rules(rule_profile='report_candidates')
    identity=next(r for r in rules if r['id']=='232cae0e-0eb4-5482-becd-06de8f65d349')
    dns=next(r for r in rules if r['title']=='lab03_01_dns')
    sha='f50e42c8dfaab649bde0398867e930b86c2a599e8db83b8260393082268f2dba'
    events=[dict(event_id=7,fields={'Hashes':'SHA256='+sha}),
            dict(event_id=22,fields={'Image':r'C:\Lab\Lab03-01.exe','QueryName':'www.practicalmalwareanalysis.com'})]
    for row in events:
        row.update(provider='Microsoft-Windows-Sysmon',computer='synthetic.invalid',timestamp='2026-12-02T00:00:00Z')
    report=analyze(json.dumps({'events':events}).encode(),rule_profile='report_candidates')
    matched={r['rule_id']:r for r in report['matches']}
    assert identity['id'] in matched and dns['id'] in matched
    assert matched[identity['id']]['rule_kind']=='sample_identity'
    assert matched[identity['id']]['applicable_event_ids']==[7]
    assert matched[dns['id']]['applicable_event_ids']==[22]
    assert report['coverage']['rule_event_ids']==[1,7,8,10,11,13,22,25]
    assert report['coverage']['completeness_proven'] is False


@pytest.mark.parametrize('source', [None, [], {'product':'windows','category':[]}, {'product':'windows','category':'process_creation','service':'other'}])
def test_bad_logsource_is_reported_without_crashing(source):
    rule=dict(id='inert',title='inert',logsource=source,detection={'selection':{'Image':'fixture'},'condition':'selection'})
    assert evaluate_rule(rule,{'fields':{}})['status']=='unsupported'
    report=analyze(b'{"events":[]}',rules=[rule])
    assert report['status']=='incomplete' and report['rules'][0]['applicable_event_ids']==[]


@pytest.mark.parametrize('profile,count', [('public',23),('course',38),('report_candidates',53)])
def test_api_worker_profile_keeps_both_generations_and_persistence(tmp_path,profile,count):
    from fastapi.testclient import TestClient
    from aegisav.api import create_app
    from aegisav.hashes import HashDatabase
    from aegisav.scanner import StaticScanner
    source=(ROOT/'backend/tests/fixtures/sysmon_coverage_synthetic.json').read_bytes()
    with TestClient(create_app(StaticScanner(HashDatabase.from_records([])),db_path=tmp_path/'tasks.sqlite3')) as client:
        response=client.post('/v1/behavior?profile='+profile,content=source)
        assert response.status_code==201,response.text
        result=response.json()
        assert result['rule_profile']==profile and len(result['rules'])==count
        assert result['coverage']['project_rule_count']==21
        assert sum(r['origin']=='project' for r in result['matches'])==3
        assert client.get('/v1/behavior/'+result['id']).json()==result
