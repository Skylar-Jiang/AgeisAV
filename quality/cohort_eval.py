"""Read-only static evaluation of existing operator-authorized local files. No acquisition or execution."""
import argparse, hashlib, json, os, platform, re, sys, time
from collections import Counter
from pathlib import Path
from threading import Event
from datetime import datetime, timezone

ROOT=Path(__file__).resolve().parents[1]
LABELS={'malicious','benign','unknown'}
SPLITS={'development','confirmation'}
MIB=1024**2

def read_manifest(path):
    with path.open('rb') as f: raw=f.read(16*MIB+1)
    if len(raw)>16*MIB: raise ValueError('Manifest too large')
    obj=json.loads(raw)
    if obj.get('schema')!=1 or not isinstance(obj.get('files'),list) or len(obj['files'])>20000: raise ValueError('Invalid manifest')
    from aegisav.evidence_audit import validate_manifest
    validate_manifest(obj)
    return obj,hashlib.sha256(raw).hexdigest()


def metrics(rows, engine=None):
    from aegisav.evidence_audit import unique_confirmation, metrics as audited_metrics
    selected=unique_confirmation({'rows':{str(i):r for i,r in enumerate(rows)}})
    origin_engine={'course_yara':'course_yara','public_yara':'public_yara'}.get(engine,engine or 'product')
    origins=None
    enabled=[r.get('enabled_yara_origins') for r in rows if 'enabled_yara_origins' in r]
    if enabled and all(x==enabled[0] for x in enabled):origins=enabled[0]
    result=audited_metrics(selected,origin_engine,origins)
    c=result['counts']
    return dict(result,**{k:c[k] for k in ('tp','fp','tn','fn')},duplicate=sum(r['status']=='duplicate' for r in rows),unknown=c['unknown_label'],abstained=c['abstain_malicious']+c['abstain_benign'],total_confirmation_rows=len(selected),completed_labelled=result['evaluated_labelled'],fpr_zero_one_sided_95_upper=result['fpr_zero_one_sided_95_upper'])



def run(manifest, source_root, output, benign_only=False):
    from aegisav.limits import file_limit
    from aegisav.scan_process import ProcessScanner
    from aegisav.tasks import ScanStopped
    obj,digest=read_manifest(manifest); source_root=source_root.resolve(strict=True)
    if output.exists() or output.resolve().is_relative_to(source_root) or output.resolve().is_relative_to(ROOT): raise ValueError('Use a fresh private output outside source and sample roots')
    if any(r['source_kind']!='benign' or r['label']!='benign' for r in obj['files']) and benign_only: raise ValueError('Benign-only mode rejects other labels/sources')
    if not benign_only and (sys.platform!='linux' or 'microsoft' in Path('/proc/version').read_text().lower() or platform.freedesktop_os_release().get('ID')!='ubuntu'):
        raise ValueError('Non-benign cohorts require the existing authorized isolated Ubuntu VM; no WSL')
    if hasattr(os,'geteuid') and os.geteuid()==0: raise ValueError('Run unelevated')
    output.mkdir(parents=True,mode=0o700,exist_ok=False); rows=[]; scanned=set(); runner=ProcessScanner(); started=time.monotonic()
    versions={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ROOT/'rules').rglob('*')) if p.is_file()}
    from aegisav.course_profiles import profile
    selected_profile=profile()
    origins=['public']+(['course'] if selected_profile!='public' else [])+(['report_candidate'] if selected_profile=='report_candidates' else [])
    config={'rule_profile':selected_profile,'enabled_yara_origins':origins,'manifest_sha256':digest,'manifest':obj,'rules_sha256':versions,'platform':platform.platform(),'python':sys.version,'file_limit':file_limit(),'course_yara_enabled':os.environ.get('AEGISAV_RULE_PROFILE','public') in ('course','report_candidates'),'policy':'alert=malicious/suspicious; negative needs SHA256 and YARA completion; optional engines tracked separately','start_utc':datetime.now(timezone.utc).isoformat()}
    (output/'protocol.json').write_text(json.dumps(config,ensure_ascii=False,indent=2),encoding='utf-8')
    with (output/'files.jsonl').open('x',encoding='utf-8') as stream:
        for entry in obj['files']:
            row={**entry,'enabled_yara_origins':origins,'course_yara_enabled':config['course_yara_enabled']}; t=time.monotonic()
            try:
                candidate=(source_root/entry['path']); path=candidate.resolve(strict=True)
                if Path(entry['path']).is_absolute() or not path.is_relative_to(source_root) or not path.is_file() or candidate.is_symlink(): raise ValueError('Invalid sample path')
                with path.open('rb') as f: data=f.read(file_limit()+1)
                if len(data)>file_limit(): raise ValueError('Input exceeds configured budget')
                actual=hashlib.sha256(data).hexdigest(); row.update(actual_sha256=actual,size_bytes=len(data))
                if actual!=entry['sha256']: raise ValueError('Identity mismatch')
                if actual in scanned: row['status']='duplicate'
                else:
                    scanned.add(actual)
                    report=runner.scan(data,Event(),time.monotonic()+120)
                    if report['sha256']!=actual or report['size_bytes']!=len(data): raise ValueError('Report identity mismatch')
                    row.update(status='completed',report=report)
            except ScanStopped as e: row.update(status='failed',error=e.status)
            except (OSError,ValueError,RuntimeError,KeyError) as e: row.update(status='failed',error=str(e)[:200])
            finally:
                row['elapsed_ms']=(time.monotonic()-t)*1000
                stream.write(json.dumps(row,ensure_ascii=False)+'\n'); stream.flush(); rows.append(row)
    completed=[r for r in rows if r['status']=='completed']; times=sorted(r['elapsed_ms'] for r in completed)
    elapsed=time.monotonic()-started
    summary=dict(input_rows=len(rows),unique_verified_files=len(scanned),status_counts=dict(Counter(r['status'] for r in rows)),completed_unique_by_source=dict(Counter(r['source_kind'] for r in completed)),elapsed_seconds=elapsed,completed_files_per_second=len(completed)/elapsed if elapsed else None,p50_ms=times[(len(times)-1)//2] if times else None,p95_ms=times[max(0,(__import__('math').ceil(.95*len(times))-1))] if times else None,metrics={e or 'product':metrics(rows,e) for e in (None,'sha256','fuzzy','yara_x','course_yara','public_yara','clamav','lightgbm')})
    from aegisav.evidence_audit import load_run, summarize
    audited=summarize(load_run(manifest,output))
    (output/'audit.json').write_text(json.dumps({'run':audited},ensure_ascii=False,indent=2,allow_nan=False),encoding='utf-8')
    summary['audit']={'path':'audit.json','manifest_sha256':digest,'integrity_verified':True,'provenance_attested':False}
    (output/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8'); return summary

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--manifest',type=Path,required=True); p.add_argument('--source-root',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    mode=p.add_mutually_exclusive_group(required=True); mode.add_argument('--benign-only',action='store_true'); mode.add_argument('--existing-isolated-ubuntu-vm',action='store_true')
    a=p.parse_args(); print(json.dumps(run(a.manifest,a.source_root,a.output,a.benign_only),ensure_ascii=False,indent=2))
