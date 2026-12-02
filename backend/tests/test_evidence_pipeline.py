import hashlib
import json
from pathlib import Path
import subprocess
import sys
import pytest
from fastapi.testclient import TestClient
from aegisav.evidence_audit import load_run, summarize, validate_manifest
from aegisav.evaluation_api import audit_bundle, EvaluationStore
from aegisav.api import create_app
from aegisav.hashes import HashDatabase
from aegisav.scanner import StaticScanner

def bundle(label='benign',source='benign',verdict='undetermined'):
    row=dict(id='control',path='control.exe',sha256='a'*64,source_kind=source,source='synthetic unit fixture',cohort='unit',label=label,label_basis='unit test only',split='confirmation',group='unit')
    text=json.dumps({'schema':1,'files':[row]},indent=2)+'\r\n'
    report=dict(sha256=row['sha256'],size_bytes=1,verdict=verdict,engines={'sha256':{'status':'no_match','evidence':[]},'yara_x':{'status':'no_match','evidence':[]},'lightgbm':{'status':'unavailable','evidence':['model_registry_unavailable']}})
    record=dict(row,status='completed',elapsed_ms=3.,actual_sha256=row['sha256'],size_bytes=1,report=report)
    protocol=dict(manifest_sha256=hashlib.sha256(text.encode()).hexdigest(),manifest=json.loads(text),rules_sha256={'rules/a':'f'*64},enabled_yara_origins=['public'],platform='fixture',python='fixture')
    return dict(schema=1,title='Synthetic unit fixture',manifest_json=text,protocol=protocol,records_jsonl=json.dumps(record)+'\n')

def encoded(x):return json.dumps(x).encode()

def test_actual_ml_string_evidence_is_compatible():
    report=audit_bundle(encoded(bundle()))
    assert report['run']['metrics']['product']['counts']['tn']==1
    assert report['run']['metrics']['lightgbm']['counts']['abstain_benign']==1
    assert report['execution_and_labels_independently_verified'] is False

def test_origin_requires_explicit_activation():
    x=bundle();del x['protocol']['enabled_yara_origins']
    m=audit_bundle(encoded(x))['run']['metrics']['public_yara']
    assert m['counts']['abstain_benign']==1 and m['fpr'] is None
    assert audit_bundle(encoded(bundle()))['run']['metrics']['public_yara']['counts']['tn']==1

def test_source_specific_contribution_and_unknown_negative():
    x=bundle();x['protocol']['enabled_yara_origins']=['public','course']
    row=json.loads(x['records_jsonl']);row['report']['verdict']='suspicious'
    row['report']['engines']['yara_x']={'status':'matched','evidence':[{'rule_id':'fixture','rule_origin':'course'}]}
    x['records_jsonl']=json.dumps(row)
    r=audit_bundle(encoded(x))['run']
    assert r['metrics']['course_yara']['counts']['fp']==1
    assert r['metrics']['public_yara']['counts']['tn']==1
    assert r['yara_origin_unique_hit_files']=={'course':1}

def test_report_boolean_size_is_not_integer_identity():
    x=bundle();row=json.loads(x['records_jsonl']);row['report']['size_bytes']=True;x['records_jsonl']=json.dumps(row)
    with pytest.raises(ValueError):audit_bundle(encoded(x))

def test_engine_identifier_and_origin_comparison_are_checked():
    x=bundle();row=json.loads(x['records_jsonl']);row['report']['engines']['yara_x']['engine_id']='clamav';x['records_jsonl']=json.dumps(row)
    with pytest.raises(ValueError):audit_bundle(encoded(x))
    new=bundle();old=bundle();del old['protocol']['enabled_yara_origins'];new['baseline']={k:old[k] for k in ['protocol','records_jsonl']}
    assert audit_bundle(encoded(new))['comparison']['origin_metrics_comparable'] is False

@pytest.mark.parametrize('bad',['../escape.exe','/absolute.exe','C:/absolute.exe','folder\\file.exe'])
def test_bad_manifest_path(bad):
    x=json.loads(bundle()['manifest_json']);x['files'][0]['path']=bad
    with pytest.raises(ValueError):validate_manifest(x)

@pytest.mark.parametrize('field,value',[('elapsed_ms',-1),('elapsed_ms',float('nan')),('status','unknown'),('actual_sha256','b'*64)])
def test_invalid_result_fields(field,value):
    x=bundle();row=json.loads(x['records_jsonl']);row[field]=value;x['records_jsonl']=json.dumps(row)
    with pytest.raises(ValueError):audit_bundle(encoded(x))

def test_missing_and_tampered_manifest():
    for kind in ['missing','manifest','rules']:
        x=bundle()
        if kind=='missing':x['records_jsonl']=''
        elif kind=='manifest':x['manifest_json']+=' '
        else:x['protocol']['rules_sha256']['rules/a']='invalid'
        with pytest.raises(ValueError):audit_bundle(encoded(x))

def test_fixture_not_counted_and_zero_denominators():
    r=audit_bundle(encoded(bundle(source='fixture')))['run']
    assert r['unique_nonfixture_confirmation']==0
    assert r['metrics']['product']['fpr'] is None

def test_same_input_comparison_has_independent_engine_changes():
    old=bundle();new=bundle()
    row=json.loads(new['records_jsonl']);row['report']['engines']['lightgbm']={'status':'no_match','evidence':[]};new['records_jsonl']=json.dumps(row)
    new['baseline']={k:old[k] for k in ['protocol','records_jsonl']}
    r=audit_bundle(encoded(new))['comparison']
    assert not r['changed_outcomes']
    assert r['engine_changes']['lightgbm'][0]['before']=='abstain'

def test_private_store_rechecks_digest(tmp_path):
    store=EvaluationStore(tmp_path/'private');r=store.import_bundle(encoded(bundle()))
    assert store.get(r['id'])['id']==r['id']
    (store.root/(r['id']+'.json')).write_bytes(b'{}')
    with pytest.raises(ValueError):store.get(r['id'])
    assert store.list()['invalid_records']==1

def test_audit_cli_export_preserves_frozen_manifest_bytes(tmp_path):
    x=bundle();manifest=tmp_path/'frozen.json';manifest.write_bytes(x['manifest_json'].encode())
    run=tmp_path/'run';run.mkdir();(run/'protocol.json').write_text(json.dumps(x['protocol']),encoding='utf-8');(run/'files.jsonl').write_text(x['records_jsonl'],encoding='utf-8')
    export=tmp_path/'bundle.json'
    command=[sys.executable,'-B','-m','aegisav.evidence_audit','--manifest',str(manifest),'--run',str(run),'--output',str(tmp_path/'audit.json'),'--export-bundle',str(export)]
    result=subprocess.run(command,capture_output=True)
    assert result.returncode==0,result.stderr
    assert audit_bundle(export.read_bytes())['run']['manifest_sha256']==x['protocol']['manifest_sha256']
    assert audit_bundle(export.read_bytes())['run']['protocol_sha256']==hashlib.sha256((run/'protocol.json').read_bytes()).hexdigest()

def test_api_auth_import_export_csv_and_persistence(tmp_path):
    token='fixture-access-token'*3
    client=TestClient(create_app(StaticScanner(HashDatabase.from_records([])),access_token=token,evaluation_dir=tmp_path/'private'),base_url='http://localhost:3417',client=('127.0.0.1',42000))
    assert client.get('/v1/evaluations',headers={'Origin':'http://localhost:3417'}).status_code==401
    headers={'Authorization':'Bearer '+token,'Origin':'http://localhost:3417'}
    r=client.post('/v1/evaluations/import',content=encoded(bundle()),headers=headers)
    assert r.status_code==201,r.text
    identity=r.json()['id']
    assert client.get('/v1/evaluations',headers=headers).json()['reports'][0]['id']==identity
    assert client.get('/v1/evaluations/'+identity+'/export',headers=headers).status_code==200
    assert client.get('/v1/evaluations/'+identity+'/errors.csv',headers=headers).status_code==200
    assert client.post('/v1/evaluations/import',json={'path':'C:/Windows'},headers=headers).status_code==422
    assert EvaluationStore(tmp_path/'private').get(identity)['id']==identity
