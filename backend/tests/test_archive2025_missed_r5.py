"""Inert controls for the larger missed-category batch and real-log rule shapes."""
import json
from pathlib import Path
import pytest
from aegisav import behavior,runtime_sigma,static_sigma,web_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert,hits
ROOT=Path(__file__).resolve().parents[2]
MARKERS={
 'Archive_Feature_NdswHttpClient':['if(ndsw===undefined)','var ndsw=true,HttpClient=function()','new XMLHttpRequest()'],
 'Archive_Feature_DefenderDisableBatch':['powershell.exe -command','Add-MpPreference -ExclusionExtension ".exe"',
   'Add-MpPreference -ExclusionExtension ".bat"','Set-MpPreference -DisableScriptScanning $true',
   'Set-MpPreference -DisableArchiveScanning $true','netsh advfirewall set allprofiles state off','getadmin.vbs'],
 'Archive_Feature_MacroStartupDllStage':['Options.DefaultFilePath(wdStartupPath)','Application.Run(',
   'Private Declare PtrSafe Function','Alias "ShellExecuteA"','"ta" & "tic.d"','"als.pumpl"'],
 'Archive_Feature_XllMediaStager':[r'D:\build\HelloWorldXll.pdb','xlAutoOpen','C:\\ProgramData\\','DirSyncScheduleDialog'],
 'Archive_Feature_MailUpgradeFields':['<form id="fm" method="POST" action="mailb.php">',
   'name="TYRdgbkNLKBIJgyfcXHBK" type="hidden"','type="password" name="HGFDSwrtbczyFGDFSfgh"',
   'type="submit" name="TETcuYGOc"','autocomplete="current-password;"'],
 'Archive_Feature_IndoWebShell':['<?php','IndoXploit','$_POST','shell_exec','ambilkata','DB_PASSWORD','zone-h.com/notify/single'],
 'Archive_Feature_FarmtechCredentialPost':['http://farmtechsuppliesnorth.co.uk/wp-admin/includes/image-edt.php',
   "type: 'POST'",'email:email','password:password','<form id="contact"','window.location.replace("https://www."+my_slice)'],
 'Archive_Feature_ExternalOleDocCampaign':['http://schemas.openxmlformats.org/package/2006/relationships',
   'http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject',
   'Target="https://ishakjohari.com/2/try.doc"','TargetMode="External"'],
}
@pytest.fixture(scope='module')
def assets():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')
def fixture(name,markers=None,wide=False,omit=None):
 markers=MARKERS[name] if markers is None else markers
 if name=='Archive_Feature_XllMediaStager':
  raw=inert((False,markers,[('urlmon.dll',['URLDownloadToFileW']),('SHELL32.dll',['ShellExecuteExW'])]),omit_import=omit,wide=wide)
  return raw+(b'\0xlAutoOpen\0' if wide and 'xlAutoOpen' in markers else b'')
 return b'INERT NONEXECUTABLE CONTROL\n'+b'.'*256+'\n'.join(markers).encode('utf-16le' if wide else 'ascii')
def check(assets,raw):
 y,a=assets;yh=hits(y,raw);sh={r['feature_set'] for r in static_sigma.analyze(raw,a)['matches']};assert yh==sh
 return yh
@pytest.mark.parametrize('name',MARKERS)
def test_every_new_rule_and_each_required_condition(assets,name):
 assert check(assets,fixture(name))=={name}
 if name!='Archive_Feature_IndoWebShell':assert check(assets,fixture(name,wide=True))=={name}
 for i in range(len(MARKERS[name])):
  assert name not in check(assets,fixture(name,MARKERS[name][:i]+MARKERS[name][i+1:]))
def test_xll_variants_and_missing_imports(assets):
 name='Archive_Feature_XllMediaStager'
 markers=MARKERS[name][:2]+['c:/programdata/','LocalAddForm']
 assert check(assets,fixture(name,markers,wide=True))=={name}
 for api in ('URLDownloadToFileW','ShellExecuteExW'):assert not check(assets,fixture(name,omit=api))
def test_near_benign_web_libraries_admin_scripts_and_xlls(assets):
 controls=[['XMLHttpRequest','eval(','document.write','HttpClient=function()'],
  ['powershell.exe -command','Set-MpPreference -DisableScriptScanning $false','getadmin.vbs'],
  ['Options.DefaultFilePath(wdStartupPath)','Application.Run(','ShellExecuteA'],
  ['<?php','$_POST','shell_exec','DB_PASSWORD'],
  ['<form id="fm" method="POST" action="mailb.php">','type="password" name="password"']]
 for markers in controls:assert not check(assets,fixture('Archive_Feature_NdswHttpClient',markers))
 assert not check(assets,fixture('Archive_Feature_XllMediaStager',MARKERS['Archive_Feature_XllMediaStager'][:3]))
@pytest.mark.parametrize('name,event_id,fields',[
 ('Archive_Feature_DefenderDisableBatch',1,{'Image':r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
  'CommandLine':'powershell Set-MpPreference -DisableScriptScanning $true'}),
 ('Archive_Feature_MacroStartupDllStage',11,{'Image':r'C:\Office\WINWORD.EXE',
  'TargetFilename':r'C:\Users\inert\AppData\Roaming\Microsoft\Word\STARTUP\Static.dll'}),
 ('Archive_Feature_IndoWebShell',1,{'ParentImage':r'C:\web\php-cgi.exe','Image':r'C:\Windows\System32\cmd.exe'}),
])
def test_sysmon_candidates_actual_event_shape_and_each_missing_field(name,event_id,fields):
 rules=behavior.load_rules(rule_profile='archive2025_candidates')
 rule=next(r for r in rules if r.get('x_aegisav',{}).get('paired_static_feature_set')==name)
 assert behavior.evaluate_rule(rule,{'event_id':event_id,'fields':fields})['status']=='matched'
 assert behavior.evaluate_rule(rule,{'event_id':999,'fields':fields})['status']=='not_observed'
 for key in fields:
  changed={k:v for k,v in fields.items() if k!=key}
  assert behavior.evaluate_rule(rule,{'event_id':event_id,'fields':changed})['status']!='matched'
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_sample_telemetry'
 assert len(behavior.load_rules())==24 and len(behavior.load_rules(rule_profile='textbook'))==78
@pytest.mark.parametrize('name,url,method,fields',[
 ('Archive_Feature_MailUpgradeFields','https://example.invalid/path/mailb.php','POST',['TYRdgbkNLKBIJgyfcXHBK','HGFDSwrtbczyFGDFSfgh']),
 ('Archive_Feature_FarmtechCredentialPost','http://farmtechsuppliesnorth.co.uk/wp-admin/includes/image-edt.php','POST',['email','password']),
 ('Archive_Feature_ExternalOleDocCampaign','https://ishakjohari.com/2/try.doc','GET',[]),
])
def test_new_http_rules_never_fetch_and_need_one_complete_request(name,url,method,fields):
 rule=next(r for r in web_sigma.load_rules() if r['x_aegisav']['paired_static_feature_set']==name)
 def wire(method=method,fields=fields):
  return json.dumps({'log':{'version':'1.2','entries':[{'request':{'method':method,'url':url,'headers':[],
   'postData':{'params':[{'name':f,'value':'INERT_SECRET_NOT_EXPORTED'} for f in fields]}}}]}}).encode()
 result=web_sigma.analyze(wire(),[rule]);assert result['matches']
 assert 'INERT_SECRET_NOT_EXPORTED' not in json.dumps(result)
 assert not web_sigma.analyze(wire(method='DELETE'),[rule])['matches']
 for i in range(len(fields)):assert not web_sigma.analyze(wire(fields=fields[:i]+fields[i+1:]),[rule])['matches']
def test_xll_native_calls_are_only_a_candidate():
 rule=next(r for r in runtime_sigma.load_rules(ROOT/'rules/sigma/archive2025_runtime') if r['x_aegisav']['paired_static_feature_set']=='Archive_Feature_XllMediaStager')
 def wire(names):return json.dumps({'schema':'aegisav-runtime-v1','processes':[{'calls':[{'api':n,'arguments':{}} for n in names]}]}).encode()
 assert runtime_sigma.analyze(wire(['URLDownloadToFileW','ShellExecuteExW']),[rule])['matches']
 assert not runtime_sigma.analyze(wire(['URLDownloadToFileW']),[rule])['matches']

def test_sequential_reused_yara_scanner_does_not_keep_previous_matches(assets):
 import yara_x
 engine,_=assets;scanner=yara_x.Scanner(engine.rules)
 inputs=[fixture('Archive_Feature_XllMediaStager'),b'ORDINARY INERT TEXT',
         fixture('Archive_Feature_NdswHttpClient'),fixture('Archive_Feature_XllMediaStager',omit='URLDownloadToFileW')]
 for raw in inputs*3:
  fresh=engine.scan(raw);reused=engine.scan(raw,_scanner=scanner)
  assert fresh['status']==reused['status']
  assert {r['rule_id'] for r in fresh['evidence']}=={r['rule_id'] for r in reused['evidence']}

def test_import_table_is_shared_within_file_and_not_between_files(assets,monkeypatch):
 original=static_sigma._parse_imports;calls=[]
 def counted(raw):
  calls.append(len(raw));return original(raw)
 monkeypatch.setattr(static_sigma,'_parse_imports',counted)
 name='Archive_Feature_XllMediaStager';_,a=assets
 assert name in {r['feature_set'] for r in static_sigma.analyze(fixture(name),a)['matches']}
 assert len(calls)==1
 assert name not in {r['feature_set'] for r in static_sigma.analyze(fixture(name,omit='ShellExecuteExW'),a)['matches']}
 assert len(calls)==2
