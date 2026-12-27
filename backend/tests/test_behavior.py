"""Harmless event descriptions only: no command in these fixtures is executed."""
import copy
import json

import pytest

from aegisav.behavior import analyze, correlate, evaluate_rule, load_rules


def event(identity=1, **fields):
    return dict(event_id=identity, provider='Microsoft-Windows-Sysmon', computer='fixture.local',
                timestamp='2026-10-19T00:00:01Z', record_id='1', fields=fields)


def test_real_sigma_matches_evidence_not_commands():
    data = event(Image=r'C:\Windows\System32\certutil.exe',
                 CommandLine='certutil -urlcache -f https://example.invalid/inert.txt',
                 ProcessGuid='{fixture-a}', ProcessId='44')
    report = analyze(json.dumps({'events': [data]}).encode())
    assert report['status'] == 'matched'
    assert report['matches'][0]['rule_id'] == '19b08b1c-861d-4e75-a1ef-ea0c1baf202b'
    assert report['matches'][0]['event_ids'] == ['e0']
    assert report['matches'][0]['author']
    assert report['coverage']['unobserved_event_ids']
    assert report['static_policy_modified'] is False


def test_xml_namespace_and_source_and_missing_fields():
    xml = b'''<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><Event><System>
    <Provider Name="Microsoft-Windows-Sysmon"/><EventID>3</EventID><EventRecordID>42</EventRecordID>
    <TimeCreated SystemTime="2026-10-19T00:00:02Z"/><Computer>fixture.local</Computer></System>
    <EventData><Data Name="ProcessGuid">{fixture-a}</Data><Data Name="DestinationIp">192.0.2.1</Data></EventData>
    </Event></Events>'''
    report = analyze(xml)
    assert report['events'][0]['record_id'] == '42'
    assert report['events'][0]['kind'] == 'network'
    assert 'ProcessId' in report['events'][0]['missing_fields']
    assert report['rules'][0]['status'] == 'not_observed'
    assert report['status'] == 'incomplete'


@pytest.mark.parametrize('raw', [b'ElfFile\x00', b'{bad', b'<!DOCTYPE x [<!ENTITY e "x">]><Events>&e;</Events>',
    b'<Events><Event>', json.dumps({'events': [event()] * 1001}).encode(), b' ' * (4*1024**2+1)],
    ids=['evtx','bad-json','entity','bad-xml','event-limit','size-limit'])
def test_rejects_invalid_and_bounded_input(raw):
    with pytest.raises(ValueError):
        analyze(raw)


def test_partial_errors_unsupported_events_and_foreign_provider_not_negative():
    report = analyze(json.dumps({'events': [event(999), {'event_id': 'bad'},
        dict(event(Image=r'C:\whoami.exe', CommandLine='whoami /groups'), provider='Other')]}).encode())
    assert report['status'] == 'incomplete'
    assert report['parse_errors'][0]['index'] == 1
    assert report['coverage']['unsupported_event_ids'] == [999]
    assert len(report['matches']) == 0


def test_sigma_unsupported_semantics_rejected_even_in_nonmatching_branch():
    rule = copy.deepcopy(load_rules()[0])
    rule['detection']['selection_bad'] = {'CommandLine|re': '(a+)+'}
    assert evaluate_rule(rule, event(Image='benign.exe'))['status'] == 'unsupported'
    rule['detection'].pop('selection_bad')
    rule['detection']['condition'] = 'selection_img | count() > 1'
    assert evaluate_rule(rule, event())['status'] == 'unsupported'


def test_missing_sigma_fields_are_unknown_not_false():
    rule = next(r for r in load_rules() if 'whoami' in r['title'].lower())
    assert evaluate_rule(rule, event(Image=r'C:\whoami.exe'))['status'] == 'field_incompatible'
    assert evaluate_rule(rule, event(Image='benign.exe', CommandLine='echo harmless'))['status'] == 'no_match'
    assert evaluate_rule(rule, event(Image=r'C:\whoami.exe', CommandLine='WHOAMI /GROUPS'))['status'] == 'matched'


def test_process_guid_and_host_scope_no_name_or_pid_guessing():
    rows = [event(ProcessGuid='{a}', ProcessId='4', Image='same.exe'),
            dict(event(ProcessGuid='{b}', ProcessId='4', Image='same.exe', ParentProcessGuid='{a}'), timestamp='2026-10-19T00:00:02Z'),
            event(3, ProcessId='4', DestinationIp='192.0.2.1'),
            dict(event(11, ProcessGuid='{a}'), computer='other.local')]
    report = analyze(json.dumps({'events': rows}).encode())
    nodes = report['processes']
    assert len(nodes) == 2
    assert nodes[1]['parent_id'] == nodes[0]['id']
    assert report['events'][2]['process_id'] is None
    assert report['events'][3]['process_id'] is None


def test_conflicting_image_cannot_end_process_or_attribute_behavior():
    create = event(ProcessGuid='A', ProcessId='7', Image='first.exe')
    stop = dict(event(5, ProcessGuid='A', ProcessId='7', Image='other.exe'),
                timestamp='2026-10-19T00:00:02Z')
    access = event(10, SourceProcessGuid='A', SourceImage='other.exe', TargetImage='first.exe')
    later = dict(event(11, ProcessGuid='A', Image='FIRST.EXE'), timestamp='2026-10-19T00:00:03Z')
    report = analyze(json.dumps({'events':[create, stop, access, later]}).encode(), rules=[])
    assert report['processes'][0]['end'] is None
    assert [e['process_id'] for e in report['events']] == ['p0', None, None, 'p0']


def test_guid_preserves_sysmon_short_image_and_unknown_exit_but_rejects_other_path():
    rows = [event(ProcessGuid='A', Image=r'C:\app\first.exe'),
            event(13, ProcessGuid='A', Image='FIRST.EXE'),
            event(13, ProcessGuid='A', Image=r'C:\other\first.exe'),
            event(5, ProcessGuid='A', Image='<unknown process>')]
    report = analyze(json.dumps({'events':rows}).encode(), rules=[])
    assert [e['process_id'] for e in report['events']] == ['p0', 'p0', None, 'p0']
    assert report['processes'][0]['end'] is not None


def test_pid_fallback_requires_explicit_creation_termination_window():
    rows = [event(ProcessId='5', Image='harmless.exe'),
            dict(event(5, ProcessId='5'), timestamp='2026-10-19T00:00:03Z'),
            dict(event(3, ProcessId='5'), timestamp='2026-10-19T00:00:02Z'),
            dict(event(3, ProcessId='5'), timestamp='2026-10-19T00:00:04Z')]
    report = analyze(json.dumps({'events': rows}).encode())
    assert report['events'][2]['process_id'] == report['processes'][0]['id']
    assert report['events'][3]['process_id'] is None


def test_no_logs_and_rule_assets_tamper_not_safe(tmp_path):
    assert analyze(b'{"events": []}')['status'] == 'not_observed'
    with pytest.raises(ValueError, match='asset'):
        load_rules(tmp_path)


def test_termination_cannot_extend_lifetime_or_create_dead_parent_edge():
    def at(second, identity, **fields):
        return dict(event(identity, **fields), timestamp=f'2026-10-19T00:00:0{second}Z')
    rows=[at(1,1,ProcessGuid='{a}',ProcessId='4',Image='parent.exe'),
          at(4,5,ProcessGuid='{a}',ProcessId='4'), # intentionally out of record order
          at(2,5,ProcessGuid='{a}',ProcessId='4'),
          at(3,3,ProcessGuid='{a}',ProcessId='4'),
          at(3,1,ProcessGuid='{b}',ProcessId='5',ParentProcessGuid='{a}',Image='child.exe')]
    report=analyze(json.dumps({'events':rows}).encode())
    assert report['processes'][0]['end'].startswith('2026-10-19T00:00:02.')
    assert report['events'][3]['process_id'] is None
    assert report['processes'][1]['parent_id'] is None


def test_disjoint_pid_lifetimes_close_without_merging():
    def at(second, identity):
        return dict(event(identity, ProcessId='4',Image='same.exe'),timestamp=f'2026-10-19T00:00:0{second}Z')
    report=analyze(json.dumps({'events':[at(1,1),at(2,5),at(3,1),at(4,3),at(5,5)]}).encode())
    assert report['processes'][1]['end'] is not None
    assert report['events'][3]['process_id']==report['processes'][1]['id']


def test_three_valued_condition_and_unsupported_branches():
    from aegisav.behavior import condition
    selections={'selection_a':True,'selection_b':None,'filter':False}
    assert condition('(selection_a or selection_b) and not filter',selections) is True
    assert condition('all of selection_*',selections) is None
    assert condition('1 of selection_*',selections) is True
    with pytest.raises(ValueError): condition('all of missing_*',selections)
    with pytest.raises(ValueError): condition('selection_a or missing',selections)


def test_pid_fallback_cannot_discard_open_competing_guid():
    def at(second, identity, **fields):
        return dict(event(identity,ProcessId='4',**fields),timestamp=f'2026-10-19T00:00:0{second}Z')
    rows=[at(1,1,ProcessGuid='{a}'),at(3,1,ProcessGuid='{b}'),
          at(5,5,ProcessGuid='{a}'),at(4,3,DestinationIp='192.0.2.1')]
    report=analyze(json.dumps({'events':rows}).encode())
    assert report['events'][3]['process_id'] is None


def test_duplicate_fields_and_oversized_normalized_evidence_fail_closed():
    with pytest.raises(ValueError): analyze(b'{"events":[],"events":[]}')
    row=event(Image='a'*4096,CommandLine='b'*4096)
    with pytest.raises(OverflowError): analyze(json.dumps({'events':[row]*100}).encode())
    report=analyze(json.dumps({'events':[event(1.5)]}).encode())
    assert report['parse_errors'] and report['status']=='incomplete'


def test_mavinject_command_must_reference_the_remote_thread_target():
    image = r'C:\Windows\System32\mavinject.exe'
    create = event(ProcessGuid='A', ProcessId='20', Image=image, ParentImage='parent.exe',
                   CommandLine='fixture 123 /INJECTRUNNING inert.dll')
    thread = event(8, SourceProcessGuid='A', SourceImage=image, TargetProcessGuid='B',
                   TargetProcessId='123', TargetImage='example.exe')

    def replay(row):
        return analyze(json.dumps({'events': [create, row]}).encode(), rules=[])['chains']

    assert replay(thread) == [dict(kind='mavinject_remote_thread', process_id='p0', event_ids=['e0', 'e1'])]
    assert not replay(dict(thread, timestamp='2026-10-19T00:01:02Z'))
    assert not replay(dict(thread, computer='other.invalid'))
    for field, value in [('TargetProcessId', '23'), ('TargetProcessGuid', 'A'), ('SourceImage', 'other.exe')]:
        assert not replay(dict(thread, fields={**thread['fields'], field: value}))


def test_same_target_chain_requires_consistent_identity_and_window():
    create=event(ProcessGuid='A', ProcessId='1', Image='a.exe', ParentImage='parent.exe', CommandLine='fixture')
    pair=dict(SourceProcessGuid='A', SourceImage='a.exe', TargetProcessGuid='B', TargetImage='b.exe')
    access=event(10, **pair, GrantedAccess='0x20')
    thread=event(8, **pair)
    thread['timestamp']='2026-10-19T00:01:01Z'
    def replay(*rows):
        return analyze(json.dumps({'events':[create,*rows]}).encode(),rules=[])
    report=replay(thread,access,access)
    assert report['chains']==[dict(kind='memory_write_thread', process_id='p0',event_ids=['e0','e3','e1'])]
    assert report['status']=='matched' and not report['matches']
    for changed in (dict(TargetProcessGuid='C'), dict(SourceProcessGuid='D'), dict(SourceImage='other'),
                    dict(TargetImage='other'), dict(GrantedAccess='0x10'),dict(GrantedAccess='invalid')):
        assert not replay(dict(access,fields={**access['fields'],**changed}),thread)['chains']
    for changed in (dict(computer='other'), dict(timestamp='2026-10-19T00:01:01.001Z'),dict(provider='Other')):
        assert not replay(access,dict(thread,**changed))['chains']
    assert not replay(create,access,thread)['chains']
    assert not replay(access, event(5,ProcessGuid='A',ProcessId='1'), thread)['chains']


def test_sensitive_read_dump_is_cooccurrence_not_order():
    create=event(ProcessGuid='A',ProcessId='1',Image='a.exe',CommandLine='fixture')
    access=event(10,SourceProcessGuid='A',SourceImage='a.exe',TargetProcessGuid='B',
                 TargetImage=r'C:\Windows\System32\lsass.exe',GrantedAccess='0x1010')
    dump=event(11,ProcessGuid='A',Image='a.exe',TargetFilename='fixture.DMP')
    for rows in ([access,dump],[dump,access]):
        assert analyze(json.dumps({'events':[create,*rows]}).encode())['chains'][0]['kind']=='sensitive_read_dump'
    dump['fields']['TargetFilename']='notes.txt'
    assert not analyze(json.dumps({'events':[create,access,dump]}).encode())['chains']


def test_logon_chain_binds_command_and_registry_value():
    create=event(ProcessGuid='A',ProcessId='1',Image=r'C:\Windows\reg.exe',
                 CommandLine='fixture add UserInitMprLogonScript test.bat')
    write=event(13,ProcessGuid='A',Image=r'C:\Windows\reg.exe',
                TargetObject=r'HKU\fixture\Environment\UserInitMprLogonScript',Details='test.bat')
    assert analyze(json.dumps({'events':[create,write]}).encode())['chains'][0]['kind']=='logon_script'
    write['fields']['Details']='other.bat'
    assert not analyze(json.dumps({'events':[create,write]}).encode())['chains']


def test_temporary_script_drop_requires_direct_child_and_same_directory_pair():
    source=dict(ProcessGuid='A',ProcessId='1',Image=r'C:\fixture.exe')
    create=event(1,**source,CommandLine='fixture',ParentImage='parent.exe')
    script=event(11,**source,TargetFilename=r'C:\Temp\Test Demo.vbs')
    exe=event(11,**source,TargetFilename=r'C:\app\app.exe')
    batch=event(11,**source,TargetFilename=r'C:\app\setup.bat')
    child=event(1,ProcessGuid='B',ProcessId='2',ParentProcessGuid='A',ParentImage=source['Image'],
                Image=r'C:\Windows\wscript.exe',CommandLine=r'wscript.exe "C:\TEMP\test demo.vbs"')
    child['timestamp']='2026-10-19T00:00:02Z'

    def replay(*rows):
        return analyze(json.dumps({'events':[create,*rows]}).encode(),rules=[])['chains']

    assert replay(child,script,exe,batch)==[dict(kind='temporary_script_drop',process_id='p0',
                                                 event_ids=['e0','e2','e3','e4','e1'])]
    assert not replay(child,script,exe)
    assert not replay(dict(child,computer='other'),script,exe,batch)
    assert not replay(dict(child,timestamp='2026-10-19T00:01:02Z'),script,exe,batch)
    for change in (dict(ParentProcessGuid='X'),dict(CommandLine=r'wscript.exe other.vbs "C:\Temp\Test Demo.vbs"')):
        assert not replay(dict(child,fields={**child['fields'],**change}),script,exe,batch)
    script['fields']['TargetFilename']=r'C:\temp\test demo.js'
    child['fields']['CommandLine']=r'wscript.exe //B //NoLogo "C:\Temp\Test Demo.js"'
    assert replay(child,script,exe,batch)
    conflict=dict(child,fields={**child['fields'],'ParentImage':'other.exe'})
    assert not replay(conflict,script,exe,batch)
    wrong_pid=dict(child,fields={**child['fields'],'ParentProcessId':'9'})
    assert not replay(wrong_pid,script,exe,batch)
    for invalid in (conflict,wrong_pid):
        report=analyze(json.dumps({'events':[create,invalid]}).encode(),rules=[])
        assert report['processes'][1]['parent_id'] is None
    batch['fields']['TargetFilename']=r'C:\other\setup.bat'
    assert not replay(child,script,exe,batch)
