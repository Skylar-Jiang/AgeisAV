"""Trusted inference worker. Input PE bytes are parsed only; never loaded or executed."""

import contextlib
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
import time


def verified_registry(root, profile, artifact, *, freeze=False):
    """Check assets and import pinned dependencies. Returns (registry, failure)."""
    from aegisav.ml_engine import MLEngine
    registry = MLEngine(root, profile=profile)
    if not registry.ready or registry.artifact_version != artifact:
        return None, {'status': 'error', 'reason': 'worker_registry_mismatch'}
    try:
        # Only this disposable Linux interpreter may freeze its import graph.
        # Restore cyclic collection before parsing any untrusted PE structures.
        disposable = freeze and sys.platform == 'linux'
        if disposable:
            import gc
            gc.disable()
        try:
            import numpy
            import lightgbm
            if disposable:
                import signify.authenticode
                gc.freeze()
        finally:
            if disposable:
                gc.enable()
        from importlib.metadata import version
        for name, expected in {'lightgbm': '4.6.0', 'numpy': '2.2.6', 'pefile': '2024.8.26',
                               'scikit-learn': '1.6.1', 'signify': '0.7.1'}.items():
            if version(name) != expected:
                raise ImportError('Unvalidated feature runtime')
    except Exception:
        return None, {'status': 'unavailable', 'reason': 'ml_dependency_version_unavailable'}
    return registry, None


def load_model(registry, root, selected):
    import lightgbm as lgb
    spec = importlib.util.spec_from_file_location('aegisav_pinned_ember_features', root / 'features.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    from aegisav.ember_features import build_extractor
    extractor = build_extractor(module, registry.manifest.get('feature_implementation', 'upstream-v3'))
    model = lgb.Booster(model_file=str(root / registry.manifest['models'][selected]['file']))
    if extractor.dim != 2568 or model.num_feature() != 2568:
        raise ValueError('Feature dimension mismatch')
    return extractor, model


def predict(registry, selected, scope, extractor, model, data):
    import numpy as np
    entry = registry.manifest['models'][selected]
    started = time.perf_counter()
    vector = extractor.feature_vector(data)
    feature_ms = (time.perf_counter() - started) * 1000
    if vector.shape != (2568,) or not np.isfinite(vector).all():
        raise ValueError('Invalid feature vector')
    started = time.perf_counter()
    score = float(model.predict(vector.reshape(1, -1), num_threads=1)[0])
    inference_ms = (time.perf_counter() - started) * 1000
    if not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError('Invalid prediction')
    return {'status': 'matched' if score >= entry['threshold'] else 'no_match',
            'reason': 'model_score_at_frozen_threshold', 'score': score, 'threshold': entry['threshold'],
            'model_id': selected, 'model_version': entry['version'], 'pe_scope': scope,
            'threshold_source': entry['threshold_source'],
            'feature_schema': registry.manifest['files']['features.py'],
            'feature_implementation': registry.manifest.get('feature_implementation', 'upstream-v3'),
            'feature_sha256': hashlib.sha256(vector.astype('<f4').tobytes()).hexdigest(),
            'feature_elapsed_ms': round(feature_ms, 3), 'inference_elapsed_ms': round(inference_ms, 3)}


def select_model(profile, scope):
    return 'win64' if profile == 'win64_low_fpr' and scope == 'win64' else 'general'


def infer(root, profile, artifact, data, health=False):
    from aegisav.ml_engine import pe_scope
    # Only this disposable Linux interpreter may freeze its import graph.
    registry, failure = verified_registry(root, profile, artifact, freeze=__name__ == '__main__')
    if failure:
        return failure
    scope = 'win32' if health else pe_scope(data)
    selected = select_model(profile, scope)
    try:
        extractor, model = load_model(registry, root, selected)
        if health:
            if 'win64' in registry.manifest['models']:
                import lightgbm as lgb
                other=lgb.Booster(model_file=str(root/registry.manifest['models']['win64']['file']))
                if other.num_feature()!=2568:raise ValueError('Win64 model feature dimension mismatch')
            return {'status':'ready','reason':'assets_feature_runtime_and_models_verified','feature_dim':2568}
        return predict(registry, selected, scope, extractor, model, data)
    except Exception:
        return {'status': 'error', 'reason': 'feature_extraction_or_prediction_failed'}


def infer_prepared(prepared, profile, data):
    """Score the single input of a standby worker whose assets were verified and loaded beforehand."""
    from aegisav.ml_engine import pe_scope
    registry, failure, models = prepared
    if failure:
        return failure
    scope = pe_scope(data)
    selected = select_model(profile, scope)
    try:
        return predict(registry, selected, scope, *models[selected], data)
    except Exception:
        return {'status': 'error', 'reason': 'feature_extraction_or_prediction_failed'}


def prepare(root, profile, artifact):
    registry, failure = verified_registry(root, profile, artifact)
    if failure:
        return registry, failure, {}
    try:
        names = {select_model(profile, scope) for scope in ('win32', 'win64')}
        return registry, None, {name: load_model(registry, root, name) for name in names}
    except Exception:
        return registry, {'status': 'error', 'reason': 'feature_extraction_or_prediction_failed'}, {}


def main():
    from aegisav.process_qos import request_full_speed
    request_full_speed()
    if sys.platform == 'linux':
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024**2, 1536 * 1024**2))
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
    root, profile, artifact = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    prepared = None
    if '--standby' in sys.argv[4:]:
        # Load everything first, then read exactly one input and exit like any other worker.
        with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            prepared = prepare(root, profile, artifact)
    data = sys.stdin.buffer.read(64 * 1024**2 + 1)
    if len(data) > 64 * 1024**2:
        result = {'status': 'error', 'reason': 'input_size_limit'}
    else:
        with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            result = (infer_prepared(prepared, profile, data) if prepared is not None else
                      infer(root, profile, artifact, data,health='--health' in sys.argv[4:]))
    sys.stdout.write(json.dumps(result, allow_nan=False))


if __name__ == '__main__':
    main()
