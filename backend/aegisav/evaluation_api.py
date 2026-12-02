"""Authenticated imports of offline cohort evidence, never arbitrary server paths or PE files."""
import asyncio
import csv
import hashlib
import io
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool
from .evidence_audit import compare, load_run, strict_json, summarize

MAX_BUNDLE=8*1024**2
MAX_REPORTS=20
ROOT=Path(__file__).resolve().parents[2]


def audit_bundle(raw):
    if len(raw)>MAX_BUNDLE:raise ValueError('Evidence bundle exceeds 8 MiB')
    obj=strict_json(raw)
    if not isinstance(obj,dict) or obj.get('schema')!=1 or set(obj)-{'schema','manifest_json','protocol','protocol_json','records_jsonl','baseline','title'}:
        raise ValueError('Invalid evidence bundle schema')
    if not isinstance(obj.get('manifest_json'),str) or not isinstance(obj.get('protocol'),dict) or not isinstance(obj.get('records_jsonl'),str):
        raise ValueError('Bundle requires frozen manifest text, protocol and complete JSONL')
    title=obj.get('title','Offline cohort audit')
    if not isinstance(title,str) or len(title)>160:raise ValueError('Invalid audit title')
    with TemporaryDirectory(prefix='aegisav-audit-') as temp:
        root=Path(temp);manifest=root/'manifest.json'
        manifest.write_bytes(obj['manifest_json'].encode('utf-8'))
        def load(record,name):
            if not isinstance(record,dict) or not isinstance(record.get('protocol'),dict) or not isinstance(record.get('records_jsonl'),str):
                raise ValueError('Invalid run records')
            path=root/name;path.mkdir()
            text=record.get('protocol_json')
            if text is not None:
                if not isinstance(text,str) or strict_json(text)!=record['protocol']:raise ValueError('Protocol bytes and embedded content differ')
                (path/'protocol.json').write_bytes(text.encode('utf-8'))
            else:(path/'protocol.json').write_text(json.dumps(record['protocol'],allow_nan=False),encoding='utf-8')
            (path/'files.jsonl').write_bytes(record['records_jsonl'].encode('utf-8'))
            return load_run(manifest,path)
        current=load(obj,'candidate')
        out={'schema':1,'title':title,'id':hashlib.sha256(raw).hexdigest(),'integrity_verified':True,
             'execution_and_labels_independently_verified':False,'final_acceptance':False,'run':summarize(current)}
        if 'baseline' in obj:
            baseline=load(obj['baseline'],'baseline')
            out.update(baseline=summarize(baseline),comparison=compare(baseline,current))
        # Keep HTTP response budgets bounded even when individual evidence fields are large.
        if len(json.dumps(out,ensure_ascii=False,allow_nan=False).encode())>16*1024**2:
            raise ValueError('Audited detail exceeds response budget; split the cohort')
        return out


class EvaluationStore:
    def __init__(self,root=None):
        self.root=Path(root).resolve() if root else None
        if self.root:
            if self.root.is_relative_to(ROOT):raise ValueError('Evaluation evidence must remain outside source')
            self.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.memory={}
        self.gate=BoundedSemaphore(1)

    def identities(self):
        if self.root:
            return sorted(p.stem for p in self.root.glob('*.json') if re.fullmatch('[a-f0-9]{64}',p.stem) and not p.is_symlink())[:MAX_REPORTS]
        return sorted(self.memory)

    def get(self,identity):
        if not re.fullmatch('[a-f0-9]{64}',identity):raise ValueError('Invalid audit identity')
        if self.root:
            path=self.root/(identity+'.json')
            if path.is_symlink():raise ValueError('Evidence symlinks are rejected')
            with path.open('rb') as stream:raw=stream.read(MAX_BUNDLE+1)
        else:raw=self.memory[identity]
        if hashlib.sha256(raw).hexdigest()!=identity:raise ValueError('Stored evidence digest mismatch')
        return audit_bundle(raw)

    def import_bundle(self,raw):
        out=audit_bundle(raw);identity=out['id']
        if identity not in self.identities() and len(self.identities())>=MAX_REPORTS:raise OverflowError('Private evidence store capacity reached')
        if self.root:
            path=self.root/(identity+'.json')
            try:
                with path.open('xb') as f:f.write(raw)
            except FileExistsError:
                self.get(identity)  # Verify, do not overwrite a corrupted record.
        else:self.memory[identity]=raw
        return out

    def list(self):
        reports=[];invalid=0
        for identity in self.identities():
            try:
                r=self.get(identity)
                reports.append({'id':identity,'title':r['title'],'manifest_sha256':r['run']['manifest_sha256'],
                    'unique_confirmation':r['run']['unique_nonfixture_confirmation'],'completed_by_source':r['run']['completed_unique_by_declared_source'],
                    'has_comparison':'comparison' in r,'integrity_verified':True,'provenance_attested':False})
            except (OSError,ValueError,KeyError):invalid+=1
        return {'reports':reports,'invalid_records':invalid,'persistent':self.root is not None,'max_reports':MAX_REPORTS}


def router_for(store):
    router=APIRouter(prefix='/v1/evaluations',tags=['offline evaluation'])
    @router.get('')
    def listing():return store.list()
    @router.post('/import',status_code=201)
    async def importing(request:Request):
        if not store.gate.acquire(blocking=False):raise HTTPException(429,'Evidence audit busy')
        try:
            data=bytearray()
            async with asyncio.timeout(10):
                async for chunk in request.stream():
                    if len(data)+len(chunk)>MAX_BUNDLE:raise HTTPException(413,'Evidence bundle exceeds 8 MiB')
                    data.extend(chunk)
            return await run_in_threadpool(store.import_bundle,bytes(data))
        except TimeoutError:raise HTTPException(408,'Evidence upload timed out')
        except (ValueError,KeyError,TypeError) as e:raise HTTPException(422,str(e)[:240])
        except OverflowError as e:raise HTTPException(507,str(e))
        except OSError:raise HTTPException(503,'Private evaluation storage unavailable')
        finally:store.gate.release()
    def report(identity):
        try:return store.get(identity)
        except (FileNotFoundError,KeyError):raise HTTPException(404,'Audit not found')
        except (ValueError,OSError):raise HTTPException(422,'Stored audit integrity check failed')
    @router.get('/{identity}')
    def detail(identity:str):return report(identity)
    @router.get('/{identity}/export')
    def export(identity:str):
        return Response(json.dumps(report(identity),ensure_ascii=False,allow_nan=False),media_type='application/json',headers={'Content-Disposition':'attachment; filename="evaluation-'+identity+'.json"'})
    @router.get('/{identity}/errors.csv')
    def errors(identity:str):
        r=report(identity);out=io.StringIO(newline='');writer=csv.writer(out)
        writer.writerow(['engine','sha256','id','label','outcome','status','error'])
        def cell(value):
            text=str(value or '')[:2000]
            return "'"+text if text.lstrip().startswith(('=','+','-','@')) else text
        for engine,metric in r['run']['metrics'].items():
            for row in metric['details']:
                writer.writerow([cell(engine)]+[cell(row.get(k)) for k in ('sha256','id','label','outcome','status','error')])
        return Response('\ufeff'+out.getvalue(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="evaluation-'+identity+'-errors.csv"'})
    return router
