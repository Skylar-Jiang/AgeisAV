"""Explain actual deployment readiness without turning missing components into negatives."""
from importlib.metadata import PackageNotFoundError, version

def inventory(scanner):
    rows=[]
    for name,engine in [('sha256',getattr(scanner,'database',None)),('fuzzy',getattr(scanner,'database',None)),('yara_x',getattr(scanner,'yara_engine',None)),('clamav',getattr(scanner,'clamav_engine',None)),('lightgbm',getattr(scanner,'ml_engine',None))]:
        ready=engine is not None;reason=None
        if ready and hasattr(engine,'probe'):
            try:ready=bool(engine.probe())
            except Exception:ready=False;reason='health_probe_failed'
        if not ready:reason=reason or getattr(engine,'health_reason',None) or 'component_unconfigured'
        engine_version=getattr(engine,'engine_version',None)
        if not engine_version and name in ('sha256','fuzzy','yara_x'):
            try:engine_version='hashlib/sha256' if name=='sha256' else 'yara-x/'+version('yara-x') if name=='yara_x' else 'tlsh-python/'+version('tlsh-python')+' ppdeep/'+version('ppdeep')
            except PackageNotFoundError:engine_version='dependency_version_unavailable'
        expected=engine_version if name=='lightgbm' else None
        if name=='lightgbm' and not ready:engine_version=None
        rows.append({'id':name,'status':'ready' if ready else 'unavailable','reason':reason,
                     'engine_version':engine_version,'expected_engine_version':expected,'artifact_version':getattr(scanner,'database_version',None) if name in ('sha256','fuzzy') else getattr(engine,'artifact_version',None)})
    return rows
