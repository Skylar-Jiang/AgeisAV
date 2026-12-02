"""Offline audit of existing AegisAV cohort_eval output. No sample access or scanning."""
import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path, PurePosixPath, PureWindowsPath

MAX_JSON = 32 * 1024 * 1024
MAX_LINE = 16 * 1024 * 1024
MAX_ROWS = 20000
MAX_RUN = 128 * 1024 * 1024
ENGINES = ('sha256', 'fuzzy', 'yara_x', 'clamav', 'lightgbm')
ORIGIN_ENGINES = {'public_yara':'public', 'course_yara':'course', 'report_candidate_yara':'report_candidate'}
DONE = ('matched', 'no_match')
VERDICTS = ('malicious', 'suspicious', 'benign', 'undetermined')
FIELDS = ('id', 'path', 'sha256', 'source_kind', 'source', 'cohort', 'label', 'label_basis', 'split', 'group')


def strict_json(raw):
    def invalid(value): raise ValueError('Non-finite JSON constant: '+value)
    return json.loads(raw, parse_constant=invalid)


def read_json(path):
    with path.open('rb') as f:
        raw = f.read(MAX_JSON + 1)
    if len(raw) > MAX_JSON:
        raise ValueError(f'JSON budget exceeded: {path.name}')
    return strict_json(raw), hashlib.sha256(raw).hexdigest()


def validate_manifest(obj):
    if not isinstance(obj, dict) or obj.get('schema') != 1 or not isinstance(obj.get('files'), list) or len(obj['files']) > MAX_ROWS:
        raise ValueError('Invalid manifest schema')
    by_id, by_sha, groups = {}, {}, {}
    for row in obj['files']:
        if not isinstance(row, dict) or any(not isinstance(row.get(k), str) or not row[k].strip() for k in FIELDS):
            raise ValueError('Incomplete manifest row')
        digest = row['sha256']
        path = PurePosixPath(row['path'])
        if path.is_absolute() or PureWindowsPath(row['path']).drive or '..' in path.parts or '\\' in row['path']:
            raise ValueError('Manifest requires relative portable paths')
        if len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Invalid SHA256')
        if row['id'] in by_id or row['label'] not in ('malicious','benign','unknown') or row['split'] not in ('development','confirmation') or row['source_kind'] not in ('course','virusshare','benign','other','fixture'):
            raise ValueError('Invalid ID, label, split or source kind')
        if row['source_kind'] == 'virusshare':
            archive = row.get('archive_sha256', '')
            if not isinstance(archive,str) or len(archive)!=64 or any(c not in '0123456789abcdef' for c in archive):
                raise ValueError('Missing/invalid archive digest')
        ident = (row['label'], row['split'], row['source_kind'])
        if digest in by_sha and by_sha[digest] != ident or row['group'] in groups and groups[row['group']] != row['split']:
            raise ValueError('Conflicting label/source or split leakage')
        by_id[row['id']] = row
        by_sha[digest] = ident
        groups[row['group']] = row['split']
    return by_id


def load_run(manifest_path, run_dir):
    manifest, digest = read_json(manifest_path)
    expected = validate_manifest(manifest)
    protocol, protocol_digest = read_json(run_dir/'protocol.json')
    if not isinstance(protocol,dict) or protocol.get('manifest_sha256') != digest or protocol.get('manifest') != manifest:
        raise ValueError('Frozen manifest does not match protocol')
    if not isinstance(protocol.get('rules_sha256'), dict) or not protocol['rules_sha256']:
        raise ValueError('Rule inventory missing')
    for key,value in protocol['rules_sha256'].items():
        if not isinstance(key,str) or not isinstance(value,str) or len(value)!=64 or any(c not in '0123456789abcdef' for c in value):
            raise ValueError('Invalid rule inventory digest')
    origins=protocol.get('enabled_yara_origins')
    if origins is not None and (not isinstance(origins,list) or any(x not in ORIGIN_ENGINES.values() for x in origins) or len(origins)!=len(set(origins))):
        raise ValueError('Invalid enabled YARA origins')
    seen, completed, duplicates = {}, set(), set()
    total_bytes=0;records_digest=hashlib.sha256()
    with (run_dir/'files.jsonl').open('rb') as f:
        while True:
            raw = f.readline(MAX_LINE + 1)
            if not raw: break
            records_digest.update(raw)
            total_bytes+=len(raw)
            if total_bytes>MAX_RUN: raise ValueError('Run budget exceeded')
            if len(raw)>MAX_LINE or len(seen)>=MAX_ROWS: raise ValueError('JSONL budget exceeded')
            row = strict_json(raw)
            if not isinstance(row,dict): raise ValueError('Invalid result row')
            ident = row.get('id')
            if not isinstance(ident,str) or ident not in expected or ident in seen: raise ValueError('Unexpected or repeated result ID')
            if any(row.get(k)!=v for k,v in expected[ident].items()): raise ValueError(f'Manifest fields differ: {ident}')
            ms = row.get('elapsed_ms')
            if type(ms) not in (int,float) or not math.isfinite(ms) or ms<0: raise ValueError(f'Invalid elapsed time: {ident}')
            status = row.get('status')
            if status not in ('completed','failed','duplicate'): raise ValueError(f'Unknown status: {ident}')
            if status in ('completed','duplicate'):
                if row.get('actual_sha256') != row['sha256'] or type(row.get('size_bytes')) is not int or row['size_bytes'] < 0: raise ValueError(f'Unverified identity: {ident}')
            if status == 'completed':
                report = row.get('report')
                if not isinstance(report,dict) or report.get('sha256')!=row['sha256'] or type(report.get('size_bytes')) is not int or report.get('size_bytes')!=row['size_bytes'] or report.get('verdict') not in VERDICTS or not isinstance(report.get('engines'),dict): raise ValueError(f'Invalid report: {ident}')
                if row['sha256'] in completed: raise ValueError('Repeated completed digest')
                for name,engine in report['engines'].items():
                    if not isinstance(engine,dict) or not isinstance(engine.get('status'),str) or not isinstance(engine.get('evidence',[]),list) or any(not isinstance(e,(dict,str)) for e in engine.get('evidence',[])): raise ValueError('Invalid engine result')
                    if 'engine_id' in engine and engine['engine_id']!=name:raise ValueError('Engine identity mismatch')
                    if name=='yara_x' and any(not isinstance(e,dict) for e in engine.get('evidence',[])):raise ValueError('Invalid YARA evidence')
                completed.add(row['sha256'])
            elif status=='duplicate': duplicates.add(row['sha256'])
            seen[ident]=row
    if set(seen)!=set(expected): raise ValueError('Missing result rows; interrupted/incomplete run')
    return {'manifest_sha256':digest,'protocol_sha256':protocol_digest,'records_sha256':records_digest.hexdigest(),'protocol':protocol,'rows':seen,'duplicates_without_completed':sorted(duplicates-completed)}


def classification(row, engine='product', enabled_yara_origins=None):
    if row['status']!='completed': return 'abstain'
    report=row['report']; engines=report['engines']
    if engine in ORIGIN_ENGINES:
        origin=ORIGIN_ENGINES[engine]
        if enabled_yara_origins is None or origin not in enabled_yara_origins:
            return 'abstain'
        item=engines.get('yara_x',{})
        if item.get('status') not in DONE:return 'abstain'
        return 'alert' if any(e.get('rule_origin')==origin for e in item.get('evidence',[])) else 'no_alert'
    if engine=='product':
        if report['verdict'] in ('malicious','suspicious'): return 'alert'
        return 'no_alert' if all(engines.get(k,{}).get('status') in DONE for k in ('sha256','yara_x')) else 'abstain'
    item=engines.get(engine,{})
    if item.get('status') not in DONE: return 'abstain'
    return 'alert' if item['status']=='matched' else 'no_alert'


def unique_confirmation(run):
    grouped={}
    for row in run['rows'].values():
        if row['split']!='confirmation' or row['source_kind']=='fixture': continue
        digest=row['sha256']; prev=grouped.get(digest)
        if prev is None or (row['status']=='completed' and prev['status']!='completed') or (row['status']=='failed' and prev['status']=='duplicate'):
            grouped[digest]=row
    return grouped


def metrics(rows, engine, enabled_yara_origins=None):
    c=Counter(); errors=[]
    for digest,row in rows.items():
        label=row['label']; state=classification(row,engine,enabled_yara_origins)
        if label=='unknown': key='unknown_label'
        elif state=='abstain': key='abstain_'+label
        elif label=='malicious': key='tp' if state=='alert' else 'fn'
        else: key='fp' if state=='alert' else 'tn'
        c[key]+=1
        if key not in ('tp','tn'): errors.append({'sha256':digest,'id':row['id'],'label':label,'outcome':key,'status':row['status'],'error':row.get('error'),'engine_status':{k:v.get('status') for k,v in row.get('report',{}).get('engines',{}).items()},'evidence':{k:v.get('evidence',[]) for k,v in row.get('report',{}).get('engines',{}).items() if v.get('evidence')}})
    tp,fp,tn,fn=(c[k] for k in ('tp','fp','tn','fn')); n=tp+fp+tn+fn; labelled=n+c['abstain_malicious']+c['abstain_benign']
    div=lambda a,b:a/b if b else None
    return {'counts':{k:c[k] for k in ('tp','fp','tn','fn','abstain_malicious','abstain_benign','unknown_label')},'evaluated_labelled':n,'total_labelled':labelled,'labelled_coverage':div(n,labelled),'precision':div(tp,tp+fp),'recall':div(tp,tp+fn),'f1':div(2*tp,2*tp+fp+fn),'accuracy':div(tp+tn,n),'fpr':div(fp,fp+tn),'fnr':div(fn,tp+fn),'fpr_zero_one_sided_95_upper':1-.05**(1/tn) if fp==0 and tn else None,'interval_assumption':'Independent representative binomial trials required; not certified by this audit','details':errors}


def summarize(run):
    rows=unique_confirmation(run); completed=[r for r in rows.values() if r['status']=='completed']
    origin_hits=Counter(); status_counts=Counter(); times=[]
    for r in completed:
        times.append(r['elapsed_ms'])
        for k,v in r['report']['engines'].items(): status_counts[(k,v['status'])]+=1
        y=r['report']['engines'].get('yara_x',{})
        if y.get('status')=='matched':
            for origin in {e.get('rule_origin','unattributed') for e in y.get('evidence',[]) if isinstance(e.get('rule_origin','unattributed'),str)}: origin_hits[origin]+=1
    times.sort()
    return {'manifest_sha256':run['manifest_sha256'],'protocol_sha256':run['protocol_sha256'],'records_sha256':run.get('records_sha256'),'input_rows':len(run['rows']),'all_input_status_counts':dict(Counter(r['status'] for r in run['rows'].values())),'fixture_rows':sum(r['source_kind']=='fixture' for r in run['rows'].values()),'unique_nonfixture_confirmation':len(rows),'completed_unique_by_declared_source':dict(Counter(r['source_kind'] for r in completed)),'duplicates_without_completed':run['duplicates_without_completed'],'metrics':{k:metrics(rows,k,run['protocol'].get('enabled_yara_origins')) for k in ('product',)+ENGINES+tuple(ORIGIN_ENGINES)},'yara_origin_unique_hit_files':dict(origin_hits),'engine_status_counts':{k:{s:n for (e,s),n in status_counts.items() if e==k} for k in ENGINES},'completed_elapsed_ms':{'n':len(times),'p50':times[math.ceil(.5*len(times))-1] if times else None,'p95':times[math.ceil(.95*len(times))-1] if times else None},'provenance_warning':'Only checks internal consistency of existing records. Cannot attest actual execution, independent labels, original file identity, or real-versus-synthetic provenance. No final acceptance granted.'}


def compare(a,b):
    if a['manifest_sha256']!=b['manifest_sha256']: raise ValueError('Different frozen input manifests')
    x,y=unique_confirmation(a),unique_confirmation(b)
    if set(x)!=set(y): raise ValueError('Different confirmation identities')
    changes=[]; counts=Counter()
    for digest in sorted(x):
        old,new=classification(x[digest]),classification(y[digest]); label=x[digest]['label']
        if old!=new:
            counts[f'{label}:{old}->{new}']+=1
            changes.append({'sha256':digest,'label':label,'before':old,'after':new,'id_before':x[digest]['id'],'id_after':y[digest]['id']})
    per_engine={}
    for engine in ENGINES+tuple(ORIGIN_ENGINES):
        entries=[]
        for digest in sorted(x):
            old=classification(x[digest],engine,a['protocol'].get('enabled_yara_origins'))
            new=classification(y[digest],engine,b['protocol'].get('enabled_yara_origins'))
            if old!=new:entries.append({'sha256':digest,'label':x[digest]['label'],'before':old,'after':new})
        per_engine[engine]=entries
    return {'changed_outcomes':changes,'transition_counts':dict(counts),'engine_changes':per_engine,'origin_metrics_comparable':a['protocol'].get('enabled_yara_origins')==b['protocol'].get('enabled_yara_origins') and a['protocol'].get('enabled_yara_origins') is not None,'origin_comparison_note':'Changed or missing origin declarations are instrumentation changes, not proof of improved detection.','same_recorded_platform':a['protocol'].get('platform')==b['protocol'].get('platform') and bool(a['protocol'].get('platform')),'same_recorded_python':a['protocol'].get('python')==b['protocol'].get('python') and bool(a['protocol'].get('python')),'same_recorded_rule_inventory':a['protocol']['rules_sha256']==b['protocol']['rules_sha256'],'timing_warning':'No causal speedup inferred: hardware, engine readiness, caching and repetitions need independent verification.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--manifest',type=Path,required=True); p.add_argument('--run',type=Path,required=True); p.add_argument('--compare-to',type=Path); p.add_argument('--output',type=Path,required=True);p.add_argument('--export-bundle',type=Path)
    a=p.parse_args(); run=load_run(a.manifest,a.run); result={'run':summarize(run)}
    if a.compare_to:
        baseline=load_run(a.manifest,a.compare_to); result.update(baseline=summarize(baseline),comparison=compare(baseline,run))
    with a.output.open('x',encoding='utf-8') as f: json.dump(result,f,ensure_ascii=False,indent=2,allow_nan=False)
    if a.export_bundle:
        bundle={'schema':1,'manifest_json':a.manifest.read_bytes().decode('utf-8'),'protocol':run['protocol'],'protocol_json':(a.run/'protocol.json').read_bytes().decode('utf-8'),'records_jsonl':(a.run/'files.jsonl').read_bytes().decode('utf-8')}
        if a.compare_to:bundle['baseline']={'protocol':baseline['protocol'],'protocol_json':(a.compare_to/'protocol.json').read_bytes().decode('utf-8'),'records_jsonl':(a.compare_to/'files.jsonl').read_bytes().decode('utf-8')}
        with a.export_bundle.open('x',encoding='utf-8',newline='\n') as f:json.dump(bundle,f,ensure_ascii=False,allow_nan=False)


if __name__=='__main__': main()
