"""Quarantine-only screening of pinned public rules against harmless local controls."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import time

def witness(text):
    # Inert PE container with literal strings only: no imported code, payload or execution.
    data=bytearray(16384);data[:2]=b'MZ';struct.pack_into('<I',data,0x3c,0x80);data[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',data,0x84,0x14c,1,0,0,0,0xe0,0x102);struct.pack_into('<H',data,0x98,0x10b);struct.pack_into('<I',data,0x98+92,16)
    data[0x178:0x180]=b'.text\0\0\0';struct.pack_into('<IIIIIIHHI',data,0x180,256,0x1000,256,0x200,0,0,0,0,0x60000020)
    strings=re.findall(r'(?m)^\s*\$\w+\s*=\s*"((?:[^"\\]|\\.)*)"',text)
    for s in strings[:100]:
        value=s.replace('\\\\','\\').replace('\\"','"').encode('utf-8')
        data.extend(value+b'\0'+value.decode('utf-8',errors='replace').encode('utf-16le')+b'\0\0')
    return bytes(data)

def screening(root,controls):
    import yara_x,yaml
    from aegisav.behavior import event_for_rule,evaluate_rule
    inventory=json.loads((root/'quality/public_candidates/INVENTORY.json').read_text(encoding='utf-8'))
    negatives=[(p.name,p.read_bytes()) for p in controls]
    output=[]
    for row in inventory['candidates']:
        data=(root/row['path']).read_bytes();assert hashlib.sha256(data).hexdigest()==row['sha256']
        result={'path':row['path'],'sha256':row['sha256'],'kind':row['kind'],'enabled':False,'real_positive_validation':False}
        started=time.perf_counter()
        if row['kind']=='yara':
            try:
                text=data.decode('utf-8-sig');rules=yara_x.compile(text);scanner=yara_x.Scanner(rules);scanner.set_timeout(1)
                result['negative_controls']=[{'control':name,'sha256':hashlib.sha256(raw).hexdigest(),'matching_rule_ids':[r.identifier for r in scanner.scan(raw).matching_rules]} for name,raw in negatives]
                raw=witness(text);result['synthetic_literal_witness']={'sha256':hashlib.sha256(raw).hexdigest(),'matching_rule_ids':[r.identifier for r in scanner.scan(raw).matching_rules]}
                result['status']='screened_only'
            except Exception as e:result.update(status='not_admitted',reason=str(e)[:500])
        else:
            rule=yaml.safe_load(data);event=event_for_rule(rule)
            result['wrong_event_control']=evaluate_rule(rule,{'event_id':255,'fields':{}})['status']
            result['missing_field_control']=evaluate_rule(rule,{'event_id':event,'fields':{}})['status']
            candidates=[]
            def fields(node):
                if isinstance(node,list):return fields(node[0]) if node else {}
                if not isinstance(node,dict):return {}
                out={}
                for key,raw in node.items():
                    values=raw if isinstance(raw,list) else [raw]
                    if not all(isinstance(v,(str,int)) for v in values):continue
                    value=' '.join(str(v) for v in values) if '|all' in key else str(values[0])
                    out[key.split('|')[0]]=value.replace('*','').replace('?','x')
                return out
            selection_nodes=[v for k,v in rule['detection'].items() if k!='condition' and not k.startswith('filter')]
            candidates=[fields(node) for node in selection_nodes]
            combined={}
            for node in candidates:combined.update(node)
            candidates.append(combined)
            result['synthetic_selector_witnesses']=[{'fields':f,'status':evaluate_rule(rule,{'event_id':event,'fields':f})['status']} for f in candidates[:20]]
            result['positive_witness_found']=any(x['status']=='matched' for x in result['synthetic_selector_witnesses'])
            result['status']='screened_only'
        result['elapsed_ms']=(time.perf_counter()-started)*1000;output.append(result)
    return {'schema':1,'records':output,'real_malware_scans':0,'default_activation':False,'interpretation':'Synthetic witnesses are partial selector/literal controls, not per-rule real malware positives. Benign hits, compile failures, missing positives and performance remain admission blockers.'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--control',type=Path,action='append',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    value=screening(Path(__file__).resolve().parents[2],a.control)
    with a.output.open('x',encoding='utf-8') as f:json.dump(value,f,indent=2,allow_nan=False)
    print('PUBLIC_SCREENING_COMPLETE files='+str(len(value['records']))+'; default_activation=false')
