from pathlib import Path
import os

from .clamav_engine import ClamAVEngine
from .hashes import HashDatabase
from .scanner import StaticScanner
from .yara_engine import load_yara_engine, YARA_VERSION
from .yara_scope import ScopedYara
from .ml_engine import MLEngine
from .native_ssdeep import select_backend

ROOT = Path(__file__).resolve().parents[2]


def build_scanner() -> StaticScanner:
    rule_dir = ROOT / "rules" / "yara"
    yara_engine = None
    if any(rule_dir.glob("*.yar")):
        yara_engine = load_yara_engine(rule_dir, rule_dir / "metadata.json")
    generic = None
    generic_state = "not_enabled"
    if os.environ.get("AEGISAV_ENABLE_GENERIC_YARA", "0") == "1":
        generic_dir = ROOT / "rules" / "yara_generic_candidates"
        try:
            generic = load_yara_engine(generic_dir, generic_dir / "metadata.json")
            generic_state = "compiled_candidate"
        except (OSError, ValueError):
            generic_state = "candidate_compile_failed"
    yara_engine = ScopedYara(yara_engine, generic, generic_state=generic_state,
                             engine_version=YARA_VERSION)
    clamav = ClamAVEngine()
    local_ml_python = ROOT / '.venv-ml' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    return StaticScanner(
        HashDatabase.from_file(ROOT / "rules" / "hashes.json"),
        yara_engine=yara_engine,
        clamav_engine=clamav,
        ssdeep_backend=select_backend(ROOT),
        ml_engine=MLEngine(os.environ.get('AEGISAV_MODEL_DIR', str(ROOT / 'models/ember2024')),
                           profile=os.environ.get('AEGISAV_ML_PROFILE', 'general'),
                           python_executable=os.environ.get('AEGISAV_ML_PYTHON') or
                           (str(local_ml_python) if local_ml_python.exists() else None)),
    )
