from pathlib import Path
import os
import time

from .clamav_engine import ClamAVEngine
from .hashes import HashDatabase
from .scanner import StaticScanner
from .yara_engine import load_yara_engine
from .native_ssdeep import select_backend
from .course_profiles import yara_dirs

ROOT = Path(__file__).resolve().parents[2]


def _load_yara(use_yara_bundle):
    rule_dir = ROOT / "rules" / "yara"
    yara_engine = None
    bundle_options = {}
    # Only the contained scan worker opts in. API health/startup still reads source.
    if use_yara_bundle:
        bundle = os.environ.get('AEGISAV_YARA_BUNDLE')
        digest = os.environ.get('AEGISAV_YARA_BUNDLE_SHA256')
        if (bundle is None) != (digest is None):
            raise ValueError('Compiled file and trusted digest must be provided together')
        if bundle is not None:
            bundle_options = dict(compiled_file=Path(bundle), compiled_sha256=digest)
            if not any(rule_dir.glob('*.yar')):
                raise ValueError('Compiled YARA bundle requires matching rule sources')
    if any(rule_dir.glob("*.yar")):
        yara_engine = load_yara_engine(rule_dir, rule_dir / "metadata.json", extra_dirs=yara_dirs(rule_dir),
                                       include_scan_helpers=True, **bundle_options)
    return yara_engine


def build_scanner(*, use_yara_bundle=False, enable_ml=True, worker_overlap=False) -> StaticScanner:
    started = time.perf_counter()
    clamav = ClamAVEngine()
    ml_engine = None
    if enable_ml:
        from .ml_engine import MLEngine

        local_ml_python = ROOT / '.venv-ml' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
        ml_engine = MLEngine(os.environ.get('AEGISAV_MODEL_DIR', str(ROOT / 'models/ember2024')),
                             profile=os.environ.get('AEGISAV_ML_PROFILE', 'general'),
                             python_executable=os.environ.get('AEGISAV_ML_PYTHON') or
                             (str(local_ml_python) if local_ml_python.exists() else None))
    scanner = StaticScanner(
        HashDatabase.from_file(ROOT / "rules" / "hashes.json"),
        clamav_engine=clamav,
        ssdeep_backend=select_backend(ROOT),
        ml_engine=ml_engine,
    )
    scanner.setup_timings_ms = {'scanner_setup': (time.perf_counter() - started) * 1000}

    def prepare_yara():
        start = time.perf_counter()
        engine = _load_yara(use_yara_bundle)
        elapsed = (time.perf_counter() - start) * 1000
        scanner.setup_timings_ms['yara_setup'] = elapsed
        scanner.setup_timings_ms['scanner_setup'] += elapsed
        return engine

    if worker_overlap:
        scanner.cache_capacity = 0
        scanner.worker_yara_loader = prepare_yara
    else:
        scanner.yara_engine = prepare_yara()
    return scanner
