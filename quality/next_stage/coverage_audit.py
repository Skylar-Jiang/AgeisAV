"""Check declared course coverage against pinned active/candidate metadata.
Does not compile, scan, or infer sample identities from filenames.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import yaml


from audit_support import bounded, digest as sha, read_json as read, require, within, yara_declarations, MAX_RULE

YARA_KINDS = {'exact_identity', 'sample_feature'}
SIGMA_KINDS = {'behavior', 'hash', 'shared_behavior', 'behavior_candidate', 'sample_identity'}


def catalog(root):
    root=Path(root).resolve()
    yara, sigma = {}, {}
    for profile, suffix in [('course','course'), ('report_candidates','report_candidates')]:
        ydir = root/'rules/yara'/suffix
        source_rules = {}; source_helpers = set()
        for path in sorted([*ydir.glob('*.yar'), *ydir.glob('*.yara')]):
            source = within(root, path.relative_to(root).as_posix())
            public, helpers = yara_declarations(bounded(source, MAX_RULE))
            for rid in public:
                require(rid not in source_rules, 'Duplicate YARA source declaration '+rid)
                source_rules[rid] = {'file':path.relative_to(root).as_posix(), 'sha256':sha(source)}
            source_helpers.update(helpers)
        metadata = read(ydir/'metadata.json')
        require({r['rule_id'] for r in metadata} == set(source_rules), 'YARA metadata/source set mismatch')
        for r in metadata:
            key = r['rule_id']
            require(key not in yara, 'duplicate YARA '+key)
            require(r['rule_kind'] in YARA_KINDS, 'Unknown YARA classification '+key)
            yara[key] = {'profile':profile,'kind':r['rule_kind'],'source':r['source'],'samples':r.get('samples') or [r['sample']], **source_rules[key]}
        sdir = root/'rules/sigma'/suffix
        for r in read(sdir/'manifest.json')['rules']:
            name = r['file']; f = sdir/name
            require(Path(name).name == name and f.resolve().is_relative_to(sdir.resolve()),'unsafe Sigma path')
            f=within(root,f.relative_to(root).as_posix())
            require(r['kind'] in SIGMA_KINDS, 'Unknown Sigma classification')
            require(sha(f)==r['sha256'],'Sigma digest mismatch '+name)
            doc=yaml.safe_load(bounded(f,MAX_RULE)); key=doc['id']
            require(key not in sigma,'duplicate Sigma '+key)
            sigma[key]={'profile':profile,'kind':r['kind'],'source':r['source'],'samples':r['samples'],'category':doc['logsource']['category'],'file':f.relative_to(root).as_posix(),'sha256':r['sha256'],'evidence_level':r.get('evidence_level')}
    return yara,sigma


def audit(root):
    root=Path(root).resolve()
    coverage=read(root/'DETECTION_COVERAGE.json'); scope=read(root/'quality/COURSE_SCOPE.json')
    require(coverage['course_scope_complete'] is False and scope['teacher_complete_scope_confirmed'] is False,'scope not confirmed; review manually')
    yara,sigma=catalog(root)
    samples=coverage['samples']; ids=[s['sample_id'] for s in samples]
    require(len(ids)==len(set(ids)) and set(ids)==set(scope['known_report_supported_samples']),'sample roster mismatch')
    rows=[]; seen_y,seen_s=set(),set(); issues=[]
    for s in samples:
        name=s['sample_id']; group={}
        for key,cat,seen in [('static_rules',yara,seen_y),('behavior_rules',sigma,seen_s)]:
            current=[]
            for row in s[key]:
                rid=row['id']; require(rid in cat,'unknown '+rid)
                r=cat[rid]; require(name in r['samples'],'sample mismatch '+rid)
                require(r['profile']==row['profile'],'profile mismatch '+rid)
                if row.get('source')!=r['source']: issues.append({'sample':name,'rule_id':rid,'issue':'source_mismatch'})
                if row.get('kind')!=r['kind']: issues.append({'sample':name,'rule_id':rid,'issue':'kind_mismatch','coverage':row.get('kind'),'catalog':r['kind']})
                require(rid not in [x['id'] for x in current],'duplicate sample-rule pair '+rid)
                seen.add(rid); current.append({'id':rid,**r})
            group[key]=current
        require(s['real_validation']=='missing_input' and s['actual_static_result'] is None and s['actual_behavior_result'] is None,'new results need separate evidence review')
        st=group['static_rules']; bh=group['behavior_rules']
        rows.append({'sample':name,'static_rule_count':len(st),'static_feature_count':sum(r['kind'] not in ('sample_identity','exact_identity','hash') for r in st),'behavior_rule_count':len(bh),'behavior_nonidentity_count':sum(r['kind'] not in ('sample_identity','exact_identity','hash') for r in bh),'rules':group,'real_verified':False,'gaps':s['gaps']})
    for rid,r in yara.items():
        for sample in r['samples']:
            if sample in ids and not any(x['sample']==sample and any(z['id']==rid for z in x['rules']['static_rules']) for x in rows): issues.append({'sample':sample,'rule_id':rid,'issue':'missing_static_association'})
    for rid,r in sigma.items():
        for sample in r['samples']:
            if sample in ids and not any(x['sample']==sample and any(z['id']==rid for z in x['rules']['behavior_rules']) for x in rows): issues.append({'sample':sample,'rule_id':rid,'issue':'missing_behavior_association'})
    identity=read(root/'quality/evidence/report_identities/IDENTITIES.json')
    identities=identity['identities']; identity_samples=set(); identity_rules=set()
    for r in identities:
        require(r['sample'] not in identity_samples and r['rule_id'] not in identity_rules, 'Duplicate identity evidence')
        identity_samples.add(r['sample']);identity_rules.add(r['rule_id'])
        f=within(root,r['image_path']); require(sha(f)==r['image_sha256'],'historical identity image mismatch')
        require(r['rule_id'] in sigma and sigma[r['rule_id']]['kind']=='sample_identity' and r['sample'] in sigma[r['rule_id']]['samples'],'identity catalog mismatch')
        sample=next((s for s in samples if s['sample_id']==r['sample']),None)
        require(sample is not None and sample['sha256']==r['sha256'] and sample['size_bytes']==r['reported_size_bytes'] and sample.get('identity_evidence')==r, 'Historical identity/coverage mismatch')
        require(sample['identity_verified'] is False and r['original_bytes_verified_this_stage'] is False and r['real_telemetry_verified_this_stage'] is False, 'Historical evidence is not real verification')
        entry=sigma[r['rule_id']];doc=yaml.safe_load(bounded(within(root,entry['file']),MAX_RULE))
        expected='(?i)(?:^|[,;])\\s*SHA256='+r['sha256']+'(?=$|[,;])'
        require(doc['detection']=={'selection':{'Hashes|re':expected},'condition':'selection'}, 'Identity selector mismatch')
        require(doc['logsource']=={'product':'windows','service':'sysmon','category':{1:'process_creation',7:'image_load'}.get(r['sysmon_event'])}, 'Identity event mismatch')
        association=next((x for x in sample['behavior_rules'] if x['id']==r['rule_id']),{})
        require(association.get('evidence_path')==r['image_path'], 'Identity image association mismatch')
    require(identity_rules=={rid for rid,r in sigma.items() if r['kind']=='sample_identity'}, 'Missing identity evidence')
    pilot=coverage['benign']['evidence']; pilot_doc=read(within(root,pilot))
    require(isinstance(pilot_doc,dict) and isinstance(pilot_doc.get('run'),dict) and isinstance(pilot_doc['run'].get('metrics'),dict), 'Invalid pilot evidence reference')
    return {'schema':1,'teacher_scope_complete':False,'new_scans':0,'known_samples':len(rows),'static_rule_catalog':len(yara),'behavior_rule_catalog':len(sigma),'static_associated_unique':len(seen_y),'behavior_associated_unique':len(seen_s),'static_missing':[r['sample'] for r in rows if not r['static_rule_count']],'nonidentity_static_missing':[r['sample'] for r in rows if not r['static_feature_count']],'behavior_missing':[r['sample'] for r in rows if not r['behavior_rule_count']],'nonidentity_behavior_missing':[r['sample'] for r in rows if not r['behavior_nonidentity_count']],'real_verified_samples':0,'historical_identity_images_verified':len(identity['identities']),'issues':issues,'rows':rows}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    value=audit(a.root)
    with a.output.open('x',encoding='utf-8') as f: json.dump(value,f,indent=2,ensure_ascii=False);f.write('\n')
    print(json.dumps({k:v for k,v in value.items() if k!='rows'},ensure_ascii=False))

if __name__=='__main__':main()
