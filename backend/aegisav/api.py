import base64
import json
import re
from urllib.parse import unquote
from pathlib import Path
import binascii
import asyncio
import sqlite3
from typing import Literal
from contextlib import asynccontextmanager, ExitStack
from threading import BoundedSemaphore

from fastapi import FastAPI, HTTPException, Request, Response, Query
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict
from starlette.concurrency import run_in_threadpool

from .scanner import StaticScanner
from .scan_process import ProcessScanner
from .tasks import ScanTasks, IdempotencyConflict, ACTIVE
from .local_access import LocalAccess, COOKIE, SESSION_SECONDS
from .behavior_api import BehaviorAPI
from .evaluation_api import EvaluationStore, router_for
from .engine_health import inventory as health_inventory
from collections import Counter


from .limits import file_limit, task_limit, request_limit, large_mode

MAX_FILES = 20
MAX_TASK_BYTES = task_limit()
MAX_REQUEST_BYTES = request_limit()  # Base64 of MAX_TASK_BYTES plus JSON framing.


class BatchRequest(BaseModel):
    files: list[str]


class TaskFile(BaseModel):
    name: str = Field(min_length=1,max_length=256)
    content_base64: str


class TaskRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    files: list[TaskFile] = Field(min_length=1,max_length=MAX_FILES)


def create_app(scanner: StaticScanner, max_file_bytes: int = file_limit(), release_id=None,
               access_token=None, frontend_dir=None, db_path=None, runner=None,
               file_timeout=120, task_timeout=600, behavior_runner=None, evaluation_dir=None) -> FastAPI:
    def manager(path=None):
        return ScanTasks(scanner, db_path=path, runner=runner, file_timeout=file_timeout,
                         task_timeout=task_timeout, service_release=release_id)
    tasks=manager()
    behavior=BehaviorAPI(lambda:tasks,runner=behavior_runner)
    evaluation=EvaluationStore(evaluation_dir or (Path(db_path).parent/'evaluations' if db_path else None))
    uploads=BoundedSemaphore(1 if large_mode() else 2)
    @asynccontextmanager
    async def lifespan(app):
        nonlocal tasks
        if db_path is not None:
            tasks.close()
            tasks=manager(db_path)
            try:
                behavior.open(db_path)
            except BaseException:
                tasks.close()
                raise
        app.state.tasks=tasks
        with ExitStack() as resources:
            try:
                if isinstance(runner, ProcessScanner):
                    resources.enter_context(runner.service_rules(scanner.yara_engine))
                yield
            finally:
                await run_in_threadpool(tasks.close)
                await run_in_threadpool(behavior.store.close)
    @asynccontextmanager
    async def upload_slot(message):
        # At most two request bodies are buffered in memory at once.
        if not uploads.acquire(blocking=False):
            raise HTTPException(429,message,headers={'Retry-After':'5'})
        try:
            yield
        finally:
            uploads.release()

    async def read_body(request, limit, message):
        raw=bytearray()
        async for chunk in request.stream():
            if len(raw)+len(chunk)>limit:
                raise HTTPException(413,message)
            raw.extend(chunk)
        return raw

    def decode_files(encoded):
        files,total=[],0
        for item in encoded:
            if len(item)>4*((max_file_bytes+2)//3):
                raise HTTPException(413,'File too large')
            data=base64.b64decode(item,validate=True)
            total+=len(data)
            if len(data)>max_file_bytes or total>MAX_TASK_BYTES:
                raise HTTPException(413,'File or task byte budget exceeded')
            files.append(data)
        return files

    app = FastAPI(title="AegisAV Static Scan API",lifespan=lifespan)
    app.state.tasks=tasks
    app.include_router(behavior.router)
    app.include_router(router_for(evaluation))

    @app.exception_handler(sqlite3.Error)
    async def database_failure(request, error):
        return JSONResponse(status_code=503,content={'detail':'Task storage unavailable; preserve the database and retry after repair'})

    @app.exception_handler(IdempotencyConflict)
    async def idempotency_conflict(request, error):
        return JSONResponse(status_code=409,content={'detail':str(error)})
    if access_token is not None:
        access = LocalAccess(access_token)
        app.middleware('http')(access.guard)

        @app.post('/v1/session')
        def session_start(request: Request, response: Response):
            if not access.bearer(request):
                raise HTTPException(401, 'Access key required to start a session')
            response.set_cookie(COOKIE, access.session(), httponly=True, samesite='strict',
                                secure=request.url.scheme == 'https', max_age=SESSION_SECONDS)
            return {'authenticated': True, 'expires_in_seconds': SESSION_SECONDS}

        @app.delete('/v1/session')
        def session_end(response: Response):
            response.delete_cookie(COOKIE)
            return {'authenticated': False}

    @app.post('/v1/tasks/{identity}/cancel')
    def task_cancel(identity: str):
        job = tasks.cancel(identity)
        if job is None:
            raise HTTPException(404, 'Task not found')
        return job

    @app.get('/v1/tasks')
    def task_list(limit: int=Query(100,ge=1,le=100), offset: int=Query(0,ge=0,le=1000000), state: Literal['all','active','terminal']='all'):
        return {'tasks':tasks.list(limit,offset,state),'persistent':tasks.persistent,'limit':limit,'offset':offset}

    @app.get('/v1/statistics')
    def task_statistics():
        return tasks.statistics()

    @app.get('/v1/tasks/{identity}')
    def task_detail(identity: str):
        job=tasks.get(identity)
        if job is None:
            raise HTTPException(404,'Task not found')
        return job

    @app.post('/v1/tasks',status_code=202)
    async def submit_task(request: Request):
        async with upload_slot('Upload capacity reached; retry shortly'):
            try:
                media=request.headers.get('content-type','').partition(';')[0].strip().lower()
                if media=='application/octet-stream':
                    encoded=request.headers.get('X-Aegis-Filename','')
                    if not encoded.isascii() or re.search(r'%(?![0-9a-fA-F]{2})',encoded):
                        raise ValueError('Invalid filename encoding')
                    name=unquote(encoded,errors='strict')
                    if not 1 <= len(name) <= 256 or re.search(r'[\x00-\x1f\x7f]',name):
                        raise ValueError('Invalid filename')
                    raw=await read_body(request,min(max_file_bytes,MAX_TASK_BYTES),'File or task byte budget exceeded')
                    files=[(name,bytes(raw))]
                else:
                    raw=await read_body(request,MAX_REQUEST_BYTES,'Task request too large')
                    body=TaskRequest.model_validate_json(raw)
                    data=decode_files([item.content_base64 for item in body.files])
                    files=[(item.name,content) for item,content in zip(body.files,data)]
                return tasks.submit(files,idempotency_key=request.headers.get('Idempotency-Key'))
            except (ValueError,binascii.Error) as error:
                raise HTTPException(422,'Invalid task files or base64') from error
            except OverflowError as error:
                raise HTTPException(429,str(error),headers={'Retry-After':'5'}) from error

    @app.get('/v1/course-coverage')
    def course_coverage():
        path=Path(__file__).resolve().parents[2]/'DETECTION_COVERAGE.json'
        try:
            report=json.loads(path.read_text(encoding='utf-8'))
        except (OSError,ValueError) as error:
            raise HTTPException(503,'Course inventory unavailable') from error
        active=getattr(getattr(scanner,'yara_engine',None),'metadata',{})
        for sample in report['samples']:
            for rule in sample['static_rules']:
                rule['loaded']=rule['id'] in active
        return report

    @app.get('/v1/rule-admission')
    def candidate_inventory():
        root=Path(__file__).resolve().parents[2]
        try:
            path=root/'quality/public_candidates/INVENTORY.json'
            with path.open('rb') as stream:raw=stream.read(2*1024**2+1)
            if len(raw)>2*1024**2:raise ValueError('inventory budget')
            obj=json.loads(raw);rows=obj['candidates'];valid=[]
            for row in rows:
                source=root/row['path']
                if not source.resolve().is_relative_to(root/'quality/public_candidates'):raise ValueError('candidate path')
                if __import__('hashlib').sha256(source.read_bytes()).hexdigest()!=row['sha256']:raise ValueError('candidate digest')
                valid.append(row)
            return {'enabled':False,'counts':{kind:sum(r['rule_count'] for r in valid if r['kind']==kind) for kind in ('yara','sigma')},
                    'stages':dict(Counter(r['stage'] for r in valid)),'sources':obj['sources'],'entries':valid[:20],
                    'note':'Quarantined public candidates, not loaded by the stable rule profiles; admission and real validation remain separate.'}
        except (OSError,ValueError,KeyError,TypeError):raise HTTPException(503,'Candidate inventory unavailable or integrity check failed')

    @app.get('/v1/quality-benchmarks')
    def quality_benchmarks():
        path=Path(__file__).resolve().parents[2]/'quality/evidence/next_stage/cache_benchmark.json'
        try:
            with path.open('rb') as stream:raw=stream.read(1024**2+1)
            if len(raw)>1024**2:raise ValueError('benchmark budget')
            obj=json.loads(raw)
            if not obj.get('input_unchanged'):raise ValueError('input changed')
            return {'available':True,**obj}
        except (OSError,ValueError):return {'available':False,'records':[],'reason':'No validated frozen-input loader comparison available'}

    @app.get('/v1/engines')
    def engine_inventory():
        model = getattr(scanner, 'ml_engine', None)
        engines=health_inventory(scanner)
        manifest=getattr(model,'manifest',None) or {}
        profile=manifest.get('models',{}).get('general' if getattr(model,'profile',None)=='general' else 'win64',{})
        metadata=getattr(getattr(scanner,'yara_engine',None),'metadata',{})
        return {'service_release': release_id, 'fusion_policy': 'evidence-or-v1','engines':engines,
                'rules':{'count':len(metadata),'entries':[{key:row.get(key) for key in ('rule_id','version','source','scope','confidence','rule_origin','rule_kind')} for row in metadata.values()]},
                'hash_reference_count':len(getattr(getattr(scanner,'database',None),'records',[])),
                'task_limits':{'max_file_bytes':max_file_bytes,'max_files':MAX_FILES,'max_task_bytes':MAX_TASK_BYTES,
                               'include_other':getattr(runner,'include_other',False),
                               'non_pe_workers':2 if getattr(runner,'non_pe_pair',None) else 1,
                               'max_pending':tasks.max_pending,'max_reserved_bytes':tasks.max_bytes,'workers':1,'persistent':tasks.persistent,
                               'file_timeout_seconds':file_timeout,'task_deadline_seconds':task_timeout,
                               'cancellation':'process_tree' if runner else 'cooperative',
                               'memory_bytes':getattr(runner,'memory_bytes',None),'automatic_resume':False},
                'ml': None if model is None else {
            'artifact_version': model.artifact_version, 'profile': getattr(model, 'profile', 'unknown'),
            'model_version':profile.get('version'),'scope':profile.get('scope'), 'threshold':profile.get('threshold'),
            'models':{name:{key:entry.get(key) for key in ('version','scope','threshold','threshold_source')}
                      for name,entry in manifest.get('models',{}).items()},
            'routing':{'win32':'general','dot_net':'general',
                       'win64':'win64' if getattr(model,'profile',None)=='win64_low_fpr' else 'general',
                       'unsupported':'abstain'},
            'feature_dim':manifest.get('feature_dim'),'feature_implementation':manifest.get('feature_implementation'),
            'assets_valid': model.assets_probe() if hasattr(model, 'assets_probe') else model.probe() if hasattr(model, 'probe') else None,
            'runtime_check': 'performed_in_bounded_inference_worker', 'deployment_fpr_guaranteed': False}}

    async def queued_reports(files):
        try:
            job=tasks.submit(files)
        except OverflowError as error:
            raise HTTPException(429,str(error),headers={'Retry-After':'5'}) from error
        while job['status'] in ACTIVE:
            await asyncio.sleep(.05)
            job=tasks.get(job['id'])
        if any(row['status']=='timed_out' for row in job['files']):
            raise HTTPException(504,'Scan process deadline exceeded; no negative result')
        if job['status'] in ('failed','interrupted'):
            raise HTTPException(503,'Scan interrupted; no negative result')
        if any(row['status']!='completed' for row in job['files']):
            raise HTTPException(422,'One or more files could not be scanned; inspect task history')
        return [dict(row['report'],**({'duplicate_of':row['duplicate_of']} if 'duplicate_of' in row else {})) for row in job['files']]

    @app.post("/v1/scan")
    async def scan(request: Request):
        async with upload_slot('Upload capacity reached'):
            data=await read_body(request,max_file_bytes,'File too large')
        try:
            if runner:
                return (await queued_reports([('upload.pe',bytes(data))]))[0]
            return await run_in_threadpool(scanner.scan, bytes(data))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/v1/scan/batch")
    async def scan_batch(request: Request):
        async with upload_slot('Upload capacity reached'):
            raw=await read_body(request,MAX_REQUEST_BYTES,'Task request too large')
            try:
                body=BatchRequest.model_validate_json(raw)
            except ValueError as error:
                raise HTTPException(422,'Invalid batch request') from error
        if not 1 <= len(body.files) <= MAX_FILES:
            raise HTTPException(422, "Batch must contain 1-20 files")
        try:
            files = decode_files(body.files)
            return {"results":await queued_reports([(str(i)+'.pe',data) for i,data in enumerate(files)]) if runner else
                    await run_in_threadpool(scanner.scan_many,files)}
        except binascii.Error as exc:
            raise HTTPException(422, "Invalid base64") from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    if frontend_dir is not None:
        app.mount('/', StaticFiles(directory=frontend_dir, html=True), name='frontend')
    return app
