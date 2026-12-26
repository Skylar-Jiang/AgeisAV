"""Harmless rule/telemetry controls, never malware execution or accuracy claims."""
import copy
import json
from pathlib import Path
import struct

import pytest

from aegisav import behavior, runtime_sigma, static_sigma

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope='module')
def static_assets():
    return static_sigma.load_assets()


@pytest.fixture(scope='module')
def runtime_rules():
    return runtime_sigma.load_rules()


def wire(processes):
    return json.dumps({'schema': 'aegisav-runtime-v1', 'processes': processes}).encode()


def calls_for(rule):
    detection = rule['detection']
    selection = detection['selection_apis']
    names = selection.get('ApiNames|contains|all', selection.get('ApiNames|contains', [])[:1])
    arguments = list(detection.get('selection_arguments', {}).get('Arguments|contains|all', []))
    arguments += detection.get('selection_argument_variant', {}).get('Arguments|contains', [])[:1]
    return [{'api': runtime_sigma.ALIASES.get(name.strip('|'), [name.strip('|')])[0],
             'arguments': {'value': '\n'.join(arguments)}} for name in names]


def test_every_rule_is_non_hash_and_separate_from_sysmon(runtime_rules, static_assets):
    assert len(runtime_rules) == 73 and len(static_assets[0]) == 91
    for rule in [*runtime_rules, *static_assets[0]]:
        assert 'hash' not in json.dumps(rule['detection']).casefold()
        assert rule['logsource']['product'] == 'aegisav'
        assert rule['x_aegisav']['automatic_malware_verdict_allowed'] is False
    assert len(behavior.load_rules(rule_profile='textbook')) == 77
    assert len(behavior.load_rules()) == 23


@pytest.mark.parametrize('sample', [row['samples'][0] for row in json.loads((ROOT / 'rules/sigma/textbook_runtime/manifest.json').read_bytes())['rules']])
def test_runtime_required_calls_and_arguments(sample, runtime_rules):
    rule = next(row for row in runtime_rules if row['x_aegisav']['samples'] == [sample])
    calls = calls_for(rule)
    def hit(data):
        result = runtime_sigma.analyze(data, [rule])
        assert result['sample_execution'] is False and result['completeness_proven'] is False
        return bool(result['matches'])
    assert hit(wire([{'calls': calls}]))
    for index in range(len(calls)):
        assert not hit(wire([{'calls': calls[:index] + calls[index + 1:]}]))
    if 'selection_arguments' in rule['detection'] or 'selection_argument_variant' in rule['detection']:
        missing = copy.deepcopy(calls)
        for call in missing:
            call['arguments'] = {}
        assert not hit(wire([{'calls': missing}]))


def test_no_cross_process_fusion_or_static_import_telemetry(runtime_rules):
    rule = next(rule for rule in runtime_rules if rule['x_aegisav']['samples'] == ['Lab12-02.exe'])
    calls = calls_for(rule)
    assert not runtime_sigma.analyze(wire([{'calls': calls[:2]}, {'calls': calls[2:]}]), [rule])['matches']
    with pytest.raises(ValueError, match='static imports'):
        runtime_sigma.analyze(json.dumps({'imports': ['CreateProcessA', 'WriteProcessMemory']}).encode(), [rule])
    assert runtime_sigma.analyze(wire([]), [rule])['status'] == 'not_observed'
    assert runtime_sigma.analyze(wire([{'calls': []}]), [rule])['status'] == 'not_observed'


def test_missing_api_arguments_are_not_a_clean_negative(runtime_rules):
    rule = next(rule for rule in runtime_rules if rule['x_aegisav']['samples'] == ['Lab11-01.exe'])
    result = runtime_sigma.analyze(wire([{'calls': [{'api': 'NtSetValueKey'}]}]), [rule])
    assert result['status'] == 'incomplete' and not result['matches']
    assert result['field_incompatible_rule_process_pairs'] == 1


def test_cape_real_shape_and_limits(runtime_rules):
    rule = next(rule for rule in runtime_rules if rule['x_aegisav']['samples'] == ['Lab11-01.exe'])
    data = {'behavior': {'processes': [{'process_name': 'renamed.exe', 'calls': [
        {'api': 'NtSetValueKey', 'arguments': [{'name': 'key_handle', 'value': r'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'},
                                              {'name': 'value_name', 'value': 'GinaDLL'},
                                              {'name': 'buffer', 'value': 'msgina32.dll'}]}]}]}}
    report = runtime_sigma.analyze(json.dumps(data).encode(), [rule])
    assert report['matches'] and report['input_source'] == 'cape_cuckoo_api_trace'
    with pytest.raises(ValueError, match='Duplicate'):
        runtime_sigma.parse(b'{"schema":"aegisav-runtime-v1","schema":"again"}')
    with pytest.raises(ValueError, match='call limit'):
        runtime_sigma.parse(wire([{'calls': [{'api': 'GetTickCount'}] * 10001}]))
    with pytest.raises(ValueError, match='4 MiB'):
        runtime_sigma.parse(b' ' * (runtime_sigma.MAX_BYTES + 1))
    with pytest.raises(ValueError, match='Non-finite'):
        runtime_sigma.parse(b'{"schema":"aegisav-runtime-v1","processes":NaN}')


def test_rule_coverage_is_not_an_accuracy_claim():
    data = json.loads((ROOT / 'rules/course_coverage.json').read_bytes())
    assert data['independent_accuracy_claim'] is False
    assert data['real_sample_testing_performed'] is False
    book = [row for row in data['samples'] if row['scope_group'] == 'textbook_supplied_72']
    assert len(book) == 72
    assert all(row['nonhash_yara'] and row['static_sigma'] and row['runtime_sigma'] for row in book)
    extra = next(row for row in data['samples'] if row['sample'] == '2-hrtg')
    assert not extra['nonhash_gap'] and not extra['runtime_gap']
    assert extra['real_sample_validation'] == 'deferred_by_user'


def test_real_static_cli_rejects_host_before_reading_input(monkeypatch, tmp_path):
    from aegisav import course_sigma_cli
    monkeypatch.setattr(course_sigma_cli.sys, 'platform', 'win32')
    source = tmp_path / 'must-not-read.exe'
    source.write_bytes(b'INERT HOST CONTROL')
    output = tmp_path / 'must-not-create.json'
    assert course_sigma_cli.main(['static', str(source), '--existing-isolated-ubuntu-vm', '--output', str(output)]) == 2
    assert not output.exists()


def test_runtime_cli_reads_json_only(tmp_path):
    from aegisav import course_sigma_cli
    source = tmp_path / 'inert-trace.json'
    source.write_bytes(wire([{'calls': [{'api': 'RegSetValueExW', 'arguments': {'name': 'GinaDLL', 'value': 'msgina32.dll', 'key': 'GinaDLL'}}]}]))
    output = tmp_path / 'result.json'
    assert course_sigma_cli.main(['runtime', str(source), '--output', str(output)]) == 0
    result = json.loads(output.read_bytes())
    assert result['sample_execution'] is False and result['matches']
    assert course_sigma_cli.main(['runtime', str(source), '--output', str(output)]) == 2


def make_control(case, pe):
    tokens = [token for group in case['groups'] for token in group['tokens'][:group['minimum']]]
    prefix = pe if case['format'] in ('pe', 'mz') else b'%PDF-1.4\n' if case['format'] == 'pdf' else b'INERT CONTROL\0'
    if case.get('ordinal_imports'):
        prefix = bytearray(prefix.ljust(0x1000, b'\0'))
        struct.pack_into('<II', prefix, 0x180, 0xE00, 0x1000)
        struct.pack_into('<I', prefix, 0x188, 0xE00)
        struct.pack_into('<II', prefix, 0x100, 0x1200, 40)
        struct.pack_into('<IIIII', prefix, 0x400, 0x1400, 0, 0, 0x1300, 0x1500)
        imported = case['ordinal_imports'][0]
        dll = imported['dll'].encode() + b'\0'
        prefix[0x500:0x500 + len(dll)] = dll
        for offset in (0x600, 0x700):
            struct.pack_into('<II', prefix, offset, 0x80000000 | imported['ordinal'], 0)
        prefix = bytes(prefix)
    return prefix + ('\0'.join(tokens) + '\0').encode() + b'\0'.join(bytes.fromhex(value) for value in case['hex_anchors'])


CONTROLS = json.loads((ROOT / 'quality/textbook_complete_controls.json').read_bytes())['cases']


@pytest.mark.parametrize('case', CONTROLS, ids=lambda row: row['rule_id'])
def test_static_literals_bytes_and_header_controls(case, pe_bytes, static_assets):
    expected = case['rule_id']
    raw = make_control(case, pe_bytes)
    report = static_sigma.analyze(raw, static_assets)
    hits = {row['feature_set'] for row in report['matches']}
    assert expected in hits
    assert report['runtime_behavior_observed'] is False and report['automatic_malware_verdict_allowed'] is False
    if case['format'] in ('pe', 'mz'):
        assert expected not in {row['feature_set'] for row in static_sigma.analyze(b'XX' + raw[2:], static_assets)['matches']}
    for index in range(len(case['hex_anchors'])):
        changed = raw.replace(bytes.fromhex(case['hex_anchors'][index]), b'INERT MISSING ANCHOR')
        assert expected not in {row['feature_set'] for row in static_sigma.analyze(changed, static_assets)['matches']}


def test_helpers_do_not_become_malware_and_viewer_download_is_distinct(pe_bytes, static_assets):
    raw = pe_bytes + b'Process Viewer v1.3\0PROCESS NAME:  %s\0CreateToolhelp32Snapshot (of processes)\0Process32First\0'
    report = static_sigma.analyze(raw, static_assets)
    assert 'PMA_Feature_Lab15_HiddenDownloader' not in {row['feature_set'] for row in report['matches']}
    assert report['matches'] and all(row['informational'] for row in report['matches'])
    raw += b'URLDownloadToFileA\0WinExec\0TalonTech Consulting LLC.\0'
    assert 'PMA_Feature_Lab15_HiddenDownloader' in {row['feature_set'] for row in static_sigma.analyze(raw, static_assets)['matches']}
    with pytest.raises(ValueError, match='16 MiB'):
        static_sigma.analyze(b'\0' * (static_sigma.LIMIT + 1), static_assets)


def test_static_sigma_matches_yara_on_independent_inert_controls(pe_bytes, static_assets):
    from aegisav.yara_engine import load_yara_engine
    course = ROOT / 'rules/yara/course'
    engine = load_yara_engine(course, course / 'metadata.json', extra_dirs=(ROOT / 'rules/yara/report_candidates',))
    for case in CONTROLS:
        raw = make_control(case, pe_bytes)
        for data in [raw, raw + b'\0UNRELATED SAFE PADDING\0', b'UNRELATED SAFE TEXT\0']:
            yara = engine.scan(data)
            assert yara['status'] in ('matched', 'no_match')
            expected = case['rule_id']
            yhit = any(row['rule_id'] == expected for row in yara['evidence'])
            shit = any(row['feature_set'] == expected for row in static_sigma.analyze(data, static_assets)['matches'])
            assert yhit == shit


@pytest.mark.parametrize('identity,fields,title', [
    (6, {'ImageLoaded': r'C:\Windows\System32\Lab10-01.sys'}, 'lab10_driver_load'),
    (8, {'SourceImage': r'C:\Lab\Lab12-01.exe', 'TargetImage': r'C:\Windows\explorer.exe'}, 'explorer_remote_thread'),
    (25, {'Image': r'C:\Windows\System32\svchost.exe', 'Type': 'Image is replaced'}, 'svchost_image_replaced'),
    (3, {'DestinationIp': '192.168.200.2', 'DestinationPort': '13330', 'Initiated': 'true'}, 'shellcode_remote_connection'),
])
def test_new_sysmon_categories_are_evaluated(identity, fields, title):
    rule = next(rule for rule in behavior.load_rules(rule_profile='textbook') if rule['title'].endswith(' - ' + title))
    assert behavior.evaluate_rule(rule, {'event_id': identity, 'fields': fields})['status'] == 'matched'
    assert behavior.evaluate_rule(rule, {'event_id': 999, 'fields': fields})['status'] == 'not_observed'
    assert behavior.evaluate_rule(rule, {'event_id': identity, 'fields': {}})['status'] == 'field_incompatible'
