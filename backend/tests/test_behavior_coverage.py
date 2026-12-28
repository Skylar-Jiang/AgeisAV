"""Synthetic descriptions only. Never run any command represented in these tests."""
import copy
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from aegisav.behavior import analyze, evaluate_rule, load_rules


# Positive and near-miss controls are independent of the YAML conditions.
CASES = [
    ('powershell_encoded', 1, {'Image': r'C:\Windows\powershell.exe', 'CommandLine': 'powershell -enc U1lOVEhFVElD'},
     {'CommandLine': 'powershell -Command Get-Content -Encoding UTF8 note.txt'}, 'CommandLine'),
    ('shadow_delete', 1, {'Image': r'C:\Windows\vssadmin.exe', 'CommandLine': 'vssadmin delete shadows /all'},
     {'CommandLine': 'vssadmin list shadows'}, 'CommandLine'),
    ('defender_disable', 1, {'Image': r'C:\Windows\powershell.exe', 'CommandLine': 'powershell Set-MpPreference -DisableRealtimeMonitoring $true'},
     {'CommandLine': 'powershell Set-MpPreference -DisableRealtimeMonitoring $false'}, 'CommandLine'),
    ('scheduled_task', 1, {'Image': r'C:\Windows\schtasks.exe', 'CommandLine': r'schtasks /create /tn Fixture /tr C:\Users\Public\inert.exe'},
     {'CommandLine': r'schtasks /create /tn Fixture /tr C:\Program Files\Vendor\app.exe'}, 'CommandLine'),
    ('service_create', 1, {'Image': r'C:\Windows\sc.exe', 'CommandLine': r'sc create Fixture binPath= C:\Temp\inert.exe'},
     {'CommandLine': 'sc query Fixture'}, 'CommandLine'),
    ('regsvr32_remote', 1, {'Image': r'C:\Windows\regsvr32.exe', 'CommandLine': 'regsvr32 /i:https://example.invalid/inert.sct scrobj.dll'},
     {'CommandLine': r'regsvr32 C:\Program Files\Vendor\component.dll'}, 'CommandLine'),
    ('mshta_remote', 1, {'Image': r'C:\Windows\mshta.exe', 'CommandLine': 'mshta https://example.invalid/inert.hta'},
     {'CommandLine': r'mshta C:\Program Files\Vendor\local.hta'}, 'CommandLine'),
    ('office_script_child', 1, {'Image': r'C:\Windows\wscript.exe', 'ParentImage': r'C:\Office\WINWORD.EXE', 'CommandLine': 'wscript inert.vbs'},
     {'ParentImage': r'C:\Windows\explorer.exe'}, 'ParentImage'),
    ('rundll32_script', 1, {'Image': r'C:\Windows\rundll32.exe', 'CommandLine': 'rundll32 javascript:synthetic-description-only'},
     {'CommandLine': 'rundll32 shell32.dll,Control_RunDLL'}, 'CommandLine'),
    ('registry_run', 13, {'TargetObject': r'HKU\fixture\Software\Microsoft\Windows\CurrentVersion\Run\Fixture', 'Details': r'C:\Users\fixture\AppData\inert.exe'},
     {'Details': r'C:\Program Files\Vendor\app.exe'}, 'Details'),
    ('registry_winlogon', 13, {'TargetObject': r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell', 'Details': r'C:\Temp\inert.exe'},
     {'Details': 'explorer.exe'}, 'Details'),
    ('startup_file', 11, {'TargetFilename': r'C:\Users\fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\inert.vbs'},
     {'TargetFilename': r'C:\Users\fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\notes.txt'}, 'TargetFilename'),
    ('script_remote_thread', 8, {'SourceProcessGuid':'{source}', 'SourceImage':r'C:\Windows\wscript.exe',
                                 'TargetImage':r'C:\Windows\explorer.exe'},
     {'SourceImage':r'C:\Tools\debugger.exe'}, 'TargetImage'),
    ('image_replaced', 25, {'Image':r'C:\Windows\app.exe', 'Type':'Image is replaced'},
     {'Type':'Other'}, 'Type'),
    ('bits_script', 1, {'Image':r'C:\Windows\bitsadmin.exe',
                        'CommandLine':'fixture /transfer job https://example.invalid/example.ps1'},
     {'CommandLine':'fixture /transfer job https://example.invalid/notes.txt'}, 'CommandLine'),
    ('comsvcs_dump', 1, {'Image':r'C:\Windows\rundll32.exe',
                         'CommandLine':'fixture comsvcs.dll [label] MiniDump [label] full'},
     {'CommandLine':'fixture comsvcs.dll [label] Register'}, 'CommandLine'),
    ('mavinject_dll', 1, {'Image':r'C:\Windows\mavinject.exe',
                          'CommandLine':'fixture /INJECTRUNNING [label] inert.dll'},
     {'CommandLine':'fixture /help inert.dll'}, 'CommandLine'),
    ('logon_script', 1, {'Image':r'C:\Windows\reg.exe',
                         'CommandLine':r'fixture add [label]\Environment /v UserInitMprLogonScript /d [label]'},
     {'CommandLine':r'fixture query [label]\Environment /v UserInitMprLogonScript'}, 'CommandLine'),
    ('service_script', 1, {'Image':r'C:\Windows\sc.exe',
                           'CommandLine':'fixture config [label] binpath [label] powershell -c [label]'},
     {'CommandLine':'fixture config [label] binpath [label] service.exe'}, 'CommandLine'),
    ('sensitive_access', 10, {'SourceProcessGuid':'{a}', 'SourceImage':r'C:\Users\Test\tool.exe',
                              'TargetImage':r'C:\Windows\lsass.exe', 'GrantedAccess':'0x1fffff'},
     {'GrantedAccess':'0x1000'}, 'TargetImage'),
    ('mavinject_thread', 8, {'SourceProcessGuid':'{a}', 'SourceImage':r'C:\Windows\mavinject.exe',
                             'TargetImage':r'C:\Windows\notepad.exe'},
     {'SourceImage':r'C:\test.exe'}, 'TargetImage'),
    ('document_runtime_script', 1, {'ParentImage': r'C:\Apps\AcroRd32.exe',
                                     'Image': r'C:\Windows\wscript.exe', 'CommandLine': 'wscript inert.vbs'},
     {'ParentImage': r'C:\Apps\viewer.exe'}, 'ParentImage'),
]


def event(identity, fields):
    return dict(event_id=identity, provider='Microsoft-Windows-Sysmon', computer='synthetic.invalid',
                timestamp='2026-12-01T00:00:00Z', record_id='1',
                fields={'ProcessGuid': '{synthetic}', 'ProcessId': '42',
                        'ParentImage': r'C:\Windows\explorer.exe', **fields})


def custom_rule(name):
    return next(r for r in load_rules() if r['source'].endswith('/aegisav_'+name+'.yml'))


@pytest.mark.parametrize('name,identity,fields,negative,missing', CASES, ids=[c[0] for c in CASES])
def test_original_rule_positive_near_miss_and_unknown(name, identity, fields, negative, missing):
    rule = custom_rule(name)
    positive = event(identity, fields)
    assert evaluate_rule(rule, positive)['status'] == 'matched'
    benign = copy.deepcopy(positive)
    benign['fields'].update(negative)
    assert evaluate_rule(rule, benign)['status'] == 'no_match'
    incomplete = copy.deepcopy(positive)
    incomplete['fields'].pop(missing)
    assert evaluate_rule(rule, incomplete)['status'] == 'field_incompatible'
    benign_report = analyze(json.dumps({'events': [benign]}).encode(), rules=[rule])
    assert benign_report['status'] == 'no_match' and not benign_report['matches']
    incomplete_report = analyze(json.dumps({'events': [incomplete]}).encode(), rules=[rule])
    assert incomplete_report['status'] == 'incomplete'
    assert incomplete_report['rules'][0]['status'] == 'field_incompatible'
    # A similarly named field in an unrelated event/provider must never match.
    assert evaluate_rule(rule, dict(positive, event_id=22))['status'] == 'not_observed'
    assert evaluate_rule(rule, dict(positive, provider='Other'))['status'] == 'not_observed'


@pytest.mark.parametrize('name,identity,fields,negative,missing', CASES, ids=[c[0] for c in CASES])
def test_full_pipeline_routes_xml_and_json(name, identity, fields, negative, missing):
    row = event(identity, fields)
    report = analyze(json.dumps({'events': [row]}).encode())
    assert report['status'] == 'matched'
    match = next(r for r in report['matches'] if r['rule_id'] == custom_rule(name)['id'])
    assert match['event_ids'] == ['e0'] and match['applicable_event_ids'] == [identity]
    assert match['origin'] == 'project' and match['license'] == 'MIT'
    assert match['rule_status'] == 'experimental' and match['tags'] and match['falsepositives']
    assert match['evaluated_events'] == 1
    assert report['coverage']['rule_count'] == 24
    assert report['coverage']['project_rule_count'] == 22
    assert report['coverage']['rule_event_ids'] == [1, 8, 10, 11, 13, 25]
    root = ET.Element('Events')
    node = ET.SubElement(root, 'Event')
    system = ET.SubElement(node, 'System')
    ET.SubElement(system, 'Provider', Name=row['provider'])
    ET.SubElement(system, 'EventID').text = str(identity)
    ET.SubElement(system, 'Computer').text = row['computer']
    ET.SubElement(system, 'TimeCreated', SystemTime=row['timestamp'])
    data = ET.SubElement(node, 'EventData')
    for key, value in row['fields'].items():
        ET.SubElement(data, 'Data', Name=key).text = value
    xml_report = analyze(ET.tostring(root))
    assert xml_report['status'] == 'matched'
    assert {r['rule_id'] for r in xml_report['matches']} == {r['rule_id'] for r in report['matches']}


def test_event_13_only_does_not_apply_to_key_delete_or_process_event():
    _, _, fields, _, _ = CASES[9]
    rule = custom_rule('registry_run')
    for identity in (1, 12, 14):
        report = analyze(json.dumps({'events': [event(identity, fields)]}).encode(), rules=[rule])
        assert report['rules'][0]['status'] == 'not_observed'
        assert not report['matches']
    benign = event(13, {'TargetObject': r'HKCU\Software\Vendor\Setting', 'Details': 'normal'})
    assert analyze(json.dumps({'events': [benign]}).encode(), rules=[rule])['status'] == 'no_match'


def test_java_child_requires_runtime_and_interpreter():
    rule = custom_rule('document_runtime_script')
    fields = {'ParentImage': r'C:\Apps\javaw.exe', 'Image': r'C:\Windows\cscript.exe'}
    assert evaluate_rule(rule, event(1, fields))['status'] == 'matched'
    for change in ({'Image': r'C:\Apps\editor.exe'}, {'ParentImage': r'C:\Apps\notjavaw.exe'}):
        assert evaluate_rule(rule, event(1, {**fields, **change}))['status'] == 'no_match'


def test_unsupported_logsource_validated_without_events():
    rule = copy.deepcopy(custom_rule('registry_run'))
    rule['logsource']['category'] = 'registry_event'
    report = analyze(b'{"events":[]}', rules=[rule])
    assert report['status'] == 'incomplete'
    assert report['rules'][0]['status'] == 'unsupported'
    assert report['rules'][0]['applicable_event_ids'] == []


def test_mixed_provenance_integrity_and_unique_ids(tmp_path):
    import shutil
    from aegisav.behavior import RULE_ROOT
    rules = load_rules()
    assert len({r['id'] for r in rules}) == len(rules) == 24
    assert len([r for r in rules if r['origin'] == 'upstream' and r['license'] == 'DRL-1.1']) == 2
    assert all(evaluate_rule(r, {'fields': {}})['status'] != 'unsupported' for r in rules)
    root = tmp_path/'rules'
    shutil.copytree(RULE_ROOT, root)
    path = root/'aegisav_startup_file.yml'
    path.write_bytes(path.read_bytes()+b'\n# changed\n')
    with pytest.raises(ValueError, match='assets'):
        load_rules(root)


def test_bundled_demo_upload_is_synthetic_and_hits_multiple_event_types():
    source = Path(__file__).parent/'fixtures/sysmon_coverage_synthetic.json'
    body = json.loads(source.read_bytes())
    assert all('synthetic' in r['computer'] for r in body['events'])
    report = analyze(source.read_bytes())
    assert report['status'] == 'matched'
    assert len(report['matches']) == 3
    assert {e['event_id'] for e in report['events']} == {1, 11, 13}


@pytest.mark.parametrize('fixture', ['sysmon_coverage_synthetic.json','sysmon_winlogbeat.jsonl'])
def test_upload_persists_original_rule_evidence(tmp_path,fixture):
    from fastapi.testclient import TestClient
    from aegisav.api import create_app
    from aegisav.hashes import HashDatabase
    from aegisav.scanner import StaticScanner
    data = (Path(__file__).parent/'fixtures'/fixture).read_bytes()
    db = tmp_path/'tasks.sqlite3'
    with TestClient(create_app(StaticScanner(HashDatabase.from_records([])), db_path=db)) as client:
        response = client.post('/v1/behavior', content=data)
        assert response.status_code == 201
        report = response.json()
        assert len(report['matches']) == 3 and report['persistent']
        assert report['static_link']['status'] == 'not_linked'
        assert client.get('/v1/behavior/'+report['id']).json() == report
    with TestClient(create_app(StaticScanner(HashDatabase.from_records([])), db_path=db)) as client:
        assert client.get('/v1/behavior/'+report['id']).json() == report


def test_incomplete_telemetry_preserves_positive_signals():
    source = Path(__file__).parent/'fixtures/sysmon_coverage_synthetic.json'
    body = json.loads(source.read_bytes())
    body['events'].append(event(255, {'Error': 'synthetic sensor error'}))
    report = analyze(json.dumps(body).encode())
    assert report['status'] == 'incomplete' and len(report['matches']) == 3


def test_actual_bounded_cli_exports_multi_event_signals(tmp_path):
    import os
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[2]
    source = root/'backend/tests/fixtures/sysmon_coverage_synthetic.json'
    output = tmp_path/'report.json'
    run = subprocess.run([sys.executable, '-B', '-m', 'aegisav.behavior_cli', str(source),
                          '--output', str(output)], cwd=root, capture_output=True, timeout=30,
                         env={**os.environ, 'PYTHONPATH': str(root/'backend')})
    assert run.returncode == 0, run.stderr
    report = json.loads(output.read_bytes())
    assert report['status'] == 'matched' and len(report['matches']) == 3


def test_winlogbeat_source_chain_and_provider_boundary():
    def line(identity, fields, provider='Microsoft-Windows-Sysmon'):
        return json.dumps({'@timestamp':'2026-12-01T00:00:00Z', 'winlog':dict(
            provider_name=provider, computer_name='test', event_id=str(identity),
            record_id=123, event_data=fields)}).encode()

    create=line(1, dict(ProcessGuid='{A}', ProcessId=4, Image=r'C:\wscript.exe',
                        CommandLine='wscript', ParentImage=r'C:\explorer.exe'))
    fields=dict(SourceProcessGUID='{a}', SourceProcessId=4, SourceImage=r'C:\wscript.exe',
                TargetImage=r'C:\explorer.exe', TargetProcessGUID='{B}')
    thread=line(8, fields)
    assert analyze(thread)['status']=='matched'
    report=analyze(b'\n'.join([create, thread, line(10, dict(fields, GrantedAccess='0x10')),
                              line(8, dict(fields, SourceProcessId=7)), line(8, fields, 'Other')]))
    assert report['status']=='incomplete'
    assert report['processes'][0]['event_ids']==['e0','e1','e2']
    assert report['matches'][0]['event_ids']==['e1','e3']
    assert report['events'][0]['record_id']=='123'
    assert analyze(line(8,dict(fields, SourceProcessGuid='{B}')))['parse_errors']
    for invalid in (thread+b'\n{}', thread+b'\n{', (thread+b'\n')*1001):
        with pytest.raises(ValueError):
            analyze(invalid)
