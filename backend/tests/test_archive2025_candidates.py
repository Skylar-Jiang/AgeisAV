"""Inert PE headers and import tables only; no machine code or malware inputs."""
from pathlib import Path
import struct
import pytest
from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]
CASES={
 'Archive_Feature_ObfuscatedServiceDropper': (False,
  ['FaNretupmoCteGmeW','TlacoLteGime','WetucexEllehS'],
  [('KERNEL32.dll',['GetTempFileNameW','WriteFile','CreateProcessW']),('ADVAPI32.dll',['OpenSCManagerW','CreateServiceW']),('SHELL32.dll',['ShellExecuteW'])]),
 'Archive_Feature_LoaderRepacker': (True,
  [r'D:\Projects\LoaderRepacker\x64\Release\LoaderRepacker.pdb'],
  [('KERNEL32.dll',['OpenProcess','ResumeThread','VirtualAlloc']),('ADVAPI32.dll',['DuplicateTokenEx','SetThreadToken','CreateProcessAsUserW']),('WTSAPI32.dll',['WTSEnumerateProcessesW'])]),
 'Archive_Feature_VuwPackedPE': (False,[r'D:\build\vuw.pdb'],
  [('KERNEL32.dll',['SetFirmwareEnvironmentVariableA','CreateNamedPipeA','GetNamedPipeHandleStateA']),('GDI32.dll',['GetBitmapBits']),('USER32.dll',['GetMessageTime'])]),
}

def inert(case,omit_import=None,markers=None,wide=False):
 x64,strings,imports=case
 raw=bytearray(0x4000);raw[:2]=b'MZ';struct.pack_into('<I',raw,0x3c,0x80);raw[0x80:0x84]=b'PE\0\0'
 optional=0xf0 if x64 else 0xe0
 struct.pack_into('<HHIIIHH',raw,0x84,0x8664 if x64 else 0x14c,1,0,0,0,optional,0x102)
 struct.pack_into('<H',raw,0x98,0x20b if x64 else 0x10b)
 struct.pack_into('<I',raw,0x98+(108 if x64 else 92),16)
 section=0x98+optional;raw[section:section+8]=b'.data\0\0\0'
 struct.pack_into('<IIIIIIHHI',raw,section+8,0x3c00,0x1000,0x3c00,0x400,0,0,0,0,0xc0000040)
 rva=lambda offset:offset-0x400+0x1000
 struct.pack_into('<II',raw,0x98+(120 if x64 else 104),rva(0x500),20*(len(imports)+1))
 for i,(dll,names) in enumerate(imports):
  base=0x800+i*0x800;value=dll.encode()+b'\0';raw[base:base+len(value)]=value
  struct.pack_into('<IIIII',raw,0x500+i*20,rva(base+0x80),0,0,rva(base),rva(base+0x100))
  for j,name in enumerate(names):
   value=b'\0\0'+('INERT_Unrelated' if name==omit_import else name).encode()+b'\0'
   at=base+0x200+j*0x100;raw[at:at+len(value)]=value
   for table in (base+0x80,base+0x100):struct.pack_into('<Q' if x64 else '<I',raw,table+j*(8 if x64 else 4),rva(at))
 return bytes(raw)+b'\0\0'+('\0'.join(strings if markers is None else markers)+'\0').encode('utf-16le' if wide else 'ascii')

@pytest.fixture(scope='module')
def candidate():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json')

def hits(candidate,raw):
 result=candidate.scan(raw);assert result['status'] in ('matched','no_match')
 return {h['rule_id'] for h in result['evidence']}

@pytest.mark.parametrize('name',CASES)
def test_complete_conjunction_and_padding(candidate,name):
 raw=inert(CASES[name])
 assert hits(candidate,raw)=={name}
 assert hits(candidate,raw+b'UNRELATED INERT PADDING')=={name}
 assert not hits(candidate,b'INERT TEXT '+raw[0x4000:])
 assert not hits(candidate,inert(CASES[name],markers=[]))
 assert not hits(candidate,raw.replace(b'MZ',b'ZZ',1))

@pytest.mark.parametrize('name,api',[(name,api) for name,case in CASES.items() for dll,apis in case[2] for api in apis])
def test_every_required_import_is_necessary(candidate,name,api):
 assert name not in hits(candidate,inert(CASES[name],omit_import=api))

def test_obfuscated_tokens_require_two_independent_fragments(candidate):
 name='Archive_Feature_ObfuscatedServiceDropper';case=CASES[name]
 for token in case[1]:assert name not in hits(candidate,inert(case,markers=[token]))
 for omitted in case[1]:assert name in hits(candidate,inert(case,markers=[s for s in case[1] if s!=omitted]))

def test_project_markers_are_not_a_generic_api_verdict(candidate):
 name='Archive_Feature_LoaderRepacker';case=CASES[name]
 for marker in [r'D:\LoaderRepacker\unrelated.pdb',r'D:\Other\Release\LoaderRepacker.pdb']:
  assert name not in hits(candidate,inert(case,markers=[marker]))
 for name in ('Archive_Feature_LoaderRepacker','Archive_Feature_VuwPackedPE'):
  assert name in hits(candidate,inert(CASES[name],wide=True))

def test_candidates_are_separate_and_unknown_labels_do_not_enable_defaults(candidate):
 root=ROOT/'rules/yara';default=load_yara_engine(root,root/'metadata.json')
 assert not set(candidate.metadata)&set(default.metadata)
 for meta in candidate.metadata.values():
  assert meta['reference_label']=='unknown'
  assert meta['enabled_by_default'] is False and meta['automatic_malware_verdict_allowed'] is False
 for source in (root/'archive2025_candidates').glob('*.yar'):
  assert 'hash.' not in source.read_text() and 'imphash' not in source.read_text()


def test_explicit_profile_includes_candidates_without_changing_default(candidate,monkeypatch):
 from aegisav.course_profiles import yara_dirs
 root=ROOT/'rules/yara'
 monkeypatch.delenv('AEGISAV_RULE_PROFILE',raising=False)
 assert yara_dirs(root)==()
 selected=load_yara_engine(root,root/'metadata.json',extra_dirs=yara_dirs(root,'archive2025_candidates'))
 assert len(selected.metadata)==403 + len(candidate.metadata)
 assert {'Aegis_HTML_ArithmeticEval', 'Aegis_HTML_ArrayCoercion'} <= set(selected.metadata)
 assert 'Aegis_DEX_TelephonyLoader' in selected.metadata
 assert set(candidate.metadata)<=set(selected.metadata)
 assert 'Archive_Feature_BuddyTransfer' in selected.metadata
 assert 'Feedback_Feature_PdfRedirectLinkFarm' not in selected.metadata
 monkeypatch.setenv('AEGISAV_RULE_PROFILE','archive2025_candidates')
 assert yara_dirs(root)==yara_dirs(root,'archive2025_candidates')
