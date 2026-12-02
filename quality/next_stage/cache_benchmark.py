"""Bounded same-input process-local loader comparison. No sample execution or default change."""
import argparse
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import time

def memory():
    if os.name!='nt':return None
    class Counters(ctypes.Structure):
        _fields_=[('cb',ctypes.c_ulong),('faults',ctypes.c_ulong)]+[(n,ctypes.c_size_t) for n in ('peak_rss','rss','peak_paged','paged','peak_nonpaged','nonpaged','pagefile','peak_pagefile')]
    row=Counters();row.cb=ctypes.sizeof(row)
    kernel=ctypes.WinDLL('kernel32',use_last_error=True);kernel.GetCurrentProcess.restype=ctypes.c_void_p
    psapi=ctypes.WinDLL('psapi',use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_ulong]
    if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(),ctypes.byref(row),row.cb):return None
    return {'rss':row.rss,'process_lifetime_peak_rss':row.peak_rss}

def run(rounds=12):
    from aegisav import rule_cache
    from aegisav.behavior import load_rules
    from aegisav.course_profiles import extra_dirs
    from aegisav.yara_engine import load_yara_engine
    root=Path(__file__).resolve().parents[2];records=[]
    digest=hashlib.sha256()
    for p in sorted((root/'rules').rglob('*')):
        if p.is_file():digest.update(p.relative_to(root).as_posix().encode()+b'\0'+p.read_bytes())
    for kind in ('yara','sigma'):
        for profile in ('public','report_candidates'):
            expected=None
            for cached in (False,True):
                os.environ['AEGISAV_RULE_CACHE']='1' if cached else '0';rule_cache.clear()
                times=[];start_cpu=time.process_time();start_wall=time.perf_counter();before=memory();failed=[]
                for i in range(rounds):
                    t=time.perf_counter()
                    if kind=='yara':
                        d=root/'rules/yara';e=load_yara_engine(d,d/'metadata.json',extra_dirs=extra_dirs(d,profile));fingerprint=e.source_sha256
                    else:
                        rules=load_rules(root/'rules/sigma',profile);fingerprint=hashlib.sha256(json.dumps(rules,sort_keys=True,default=str).encode()).hexdigest()
                    if expected is None:expected=fingerprint
                    if expected!=fingerprint:failed.append(i)
                    times.append((time.perf_counter()-t)*1000)
                elapsed=time.perf_counter()-start_wall;warm=sorted(times[1:])
                records.append({'kind':kind,'profile':profile,'cache':cached,'rounds':rounds,'cold_ms':times[0],'warm_p50_ms':warm[math.ceil(.5*len(warm))-1],'warm_p95_ms':warm[math.ceil(.95*len(warm))-1],'cpu_seconds':time.process_time()-start_cpu,'elapsed_seconds':elapsed,'loads_per_second':rounds/elapsed,'memory_before':before,'memory_after':memory(),'identity_mismatch_rounds':failed,'failure_rate':len(failed)/rounds,'fingerprint':expected,'all_ms':times})
    after=hashlib.sha256()
    for p in sorted((root/'rules').rglob('*')):
        if p.is_file():after.update(p.relative_to(root).as_posix().encode()+b'\0'+p.read_bytes())
    return {'schema':1,'frozen_rules_sha256':digest.hexdigest(),'input_unchanged':digest.hexdigest()==after.hexdigest(),'records':records,'default_enabled':False,'interpretation':'Loader-only, same-process reuse. Disposable product workers still incur cold starts. No end-to-end throughput/recall claim; all regressions and memory retention remain visible.'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--rounds',type=int,default=12);a=p.parse_args()
    if not 3<=a.rounds<=50:p.error('rounds must be 3..50')
    value=run(a.rounds)
    with a.output.open('x',encoding='utf-8') as f:json.dump(value,f,indent=2,allow_nan=False)
    print('CACHE_BENCHMARK_COMPLETE; default_enabled=false')
