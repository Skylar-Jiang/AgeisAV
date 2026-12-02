"""Compare the original parser with candidate profiles on frozen synthetic events."""
import hashlib,json,math,platform,statistics,subprocess,time,types
from pathlib import Path
from aegisav.behavior import analyze,load_rules
ROOT=Path(__file__).resolve().parents[1]
BASE='ea66a72b13d1ebb40fb986e8d398dbdb9c80708f'
def run():
    base=types.ModuleType('baseline_behavior');base.__file__=str(ROOT/'backend/aegisav/behavior.py')
    source=subprocess.check_output(['git','show',BASE+':backend/aegisav/behavior.py'],cwd=ROOT)
    exec(compile(source,base.__file__,'exec'),base.__dict__)
    rows=[]
    for line in (ROOT/'quality/synthetic_events.jsonl').read_text().splitlines():
        x=json.loads(line)['Event'];s=x['System'];rows.append(dict(event_id=s['EventID'],record_id=str(s['EventRecordID']),computer=s['Computer'],provider=s['Provider']['#attributes']['Name'],timestamp=s['TimeCreated']['#attributes']['SystemTime'],fields=x['EventData']))
    data=json.dumps({'events':rows}).encode(); configs={'baseline_public':lambda:base.analyze(data),'candidate_public':lambda:analyze(data,rule_profile='public'),'candidate_course':lambda:analyze(data,rule_profile='course'),'candidate_report':lambda:analyze(data,rule_profile='report_candidates')};results={}
    for k,f in configs.items():
        times=[]
        for i in range(25):
            t=time.perf_counter();r=f();times.append((time.perf_counter()-t)*1000)
        results[k]={'raw_ms':times,'p50_ms':statistics.median(times),'p95_ms':sorted(times)[math.ceil(.95*len(times))-1],'matched_pairs':sum(len(x['event_ids']) for x in r['matches']),'status':r['status'],'rule_count':len(r['rules'])}
    return {'input_sha256':hashlib.sha256(data).hexdigest(),'source':'synthetic only','platform':platform.platform(),'iterations':25,'scope':'in-process parsing + rule load, no product end-to-end or CPU/memory claims','results':results}
if __name__=='__main__': print(json.dumps(run(),indent=2))
