import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from aegisav.yara_engine import load_yara_engine
from test_yara_rules import RULE, make_rules


def bundle_for(tmp_path):
    from experiments.yara_bundle import build_bundle
    rules, metadata = make_rules(tmp_path)
    output = tmp_path / 'rules.bundle'
    digest = build_bundle(rules, metadata, output)
    return rules, metadata, output, digest


def test_bundle_reuses_compilation_with_identical_positive_and_negative_evidence(tmp_path, pe_bytes, monkeypatch):
    rules, metadata, output, digest = bundle_for(tmp_path)
    reference = load_yara_engine(rules, metadata)
    def unexpected_compile(*args, **kwargs):
        pytest.fail('A verified bundle must not compile rules again')
    monkeypatch.setattr('aegisav.yara_engine.yara_x.compile', unexpected_compile)
    candidate = load_yara_engine(rules, metadata, compiled_file=output, compiled_sha256=digest)
    for data in (b'', pe_bytes, pe_bytes + b'AEGIS_SAFE_MARKER', b'AEGIS_SAFE_MARKER' * 20):
        before, after = reference.scan(data), candidate.scan(data)
        before.pop('elapsed_ms'); after.pop('elapsed_ms')
        assert before == after


def test_service_bundle_lifetime_and_pins(tmp_path, monkeypatch):
    from aegisav.scan_process import ProcessScanner
    rules, metadata = make_rules(tmp_path)
    engine = load_yara_engine(rules, metadata)
    monkeypatch.setenv('AEGISAV_NON_PE_WORKERS', '2')
    monkeypatch.setenv('AEGISAV_AUTO_YARA_BUNDLE', '1')
    for name in ('AEGISAV_YARA_BUNDLE', 'AEGISAV_YARA_BUNDLE_SHA256'):
        monkeypatch.delenv(name, raising=False)
    runner = ProcessScanner.for_static_service()
    workers = (runner, *runner.non_pe_pair)
    with pytest.raises(RuntimeError, match='shutdown'):
        with runner.service_rules(engine):
            path, digest = runner.service_bundle
            assert all(w.service_bundle == (path, digest) for w in workers)
            assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest
            assert 'AEGISAV_YARA_BUNDLE' not in os.environ
            raise RuntimeError('shutdown')
    assert not Path(path).exists() and all(w.service_bundle is None for w in workers)
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE', 'explicit')
    with runner.service_rules(engine):
        assert runner.service_bundle is None


def test_bundle_rejects_changed_bytes(tmp_path):
    rules, metadata, output, digest = bundle_for(tmp_path)
    output.write_bytes(output.read_bytes() + b'changed')
    with pytest.raises(ValueError, match='digest'):
        load_yara_engine(rules, metadata, compiled_file=output, compiled_sha256=digest)


@pytest.mark.parametrize('change', ['source', 'metadata'])
def test_bundle_rejects_changed_rules_or_provenance(tmp_path, change):
    rules, metadata, output, digest = bundle_for(tmp_path)
    if change == 'source':
        (rules / 'test.yar').write_text(RULE.replace('AEGIS_SAFE_MARKER', 'ANOTHER_MARKER'))
    else:
        content = json.loads(metadata.read_text())
        content[0]['version'] = '2.0.0'
        metadata.write_text(json.dumps(content))
    with pytest.raises(ValueError, match='source'):
        load_yara_engine(rules, metadata, compiled_file=output, compiled_sha256=digest)


def test_bundle_rejects_runtime_version_mismatch(tmp_path):
    rules, metadata, output, _ = bundle_for(tmp_path)
    header, payload = output.read_bytes().split(b'\n', 1)
    header = json.loads(header)
    header['yara_version'] = 'unvalidated-version'
    raw = json.dumps(header).encode() + b'\n' + payload
    output.write_bytes(raw)
    with pytest.raises(ValueError, match='version'):
        load_yara_engine(rules, metadata, compiled_file=output, compiled_sha256=hashlib.sha256(raw).hexdigest())


def test_bundle_rejects_over_budget_and_incomplete_configuration(tmp_path):
    rules, metadata = make_rules(tmp_path)
    output = tmp_path / 'oversized.bundle'
    output.write_bytes(b'X' * (8 * 1024**2 + 1))
    with pytest.raises(ValueError, match='size'):
        load_yara_engine(rules, metadata, compiled_file=output, compiled_sha256='0' * 64)
    with pytest.raises(ValueError, match='together'):
        load_yara_engine(rules, metadata, compiled_file=output)
    with pytest.raises(ValueError, match='together'):
        load_yara_engine(rules, metadata, compiled_sha256='0' * 64)


def test_bundle_builder_preserves_existing_candidate(tmp_path):
    from experiments.yara_bundle import build_bundle
    rules, metadata, output, digest = bundle_for(tmp_path)
    assert hashlib.sha256(output.read_bytes()).hexdigest() == digest
    with pytest.raises(FileExistsError):
        build_bundle(rules, metadata, output)
    assert hashlib.sha256(output.read_bytes()).hexdigest() == digest


def test_runtime_bundle_is_opt_in_and_preserves_scan_evidence(tmp_path, pe_bytes, monkeypatch):
    from aegisav import runtime
    from experiments.yara_bundle import build_bundle
    root = tmp_path / 'rules'
    root.mkdir()
    rules, metadata = make_rules(root)
    rules.rename(root / 'yara')
    rules = root / 'yara'
    metadata.rename(rules / 'metadata.json')
    (root / 'hashes.json').write_text('[]', encoding='utf-8')
    bundle = tmp_path / 'verified.bundle'
    digest = build_bundle(rules, rules / 'metadata.json', bundle)
    monkeypatch.setattr(runtime, 'ROOT', tmp_path)
    monkeypatch.delenv('AEGISAV_RULE_PROFILE', raising=False)
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE', str(bundle))
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE_SHA256', digest)
    reference = runtime.build_scanner().yara_engine
    def unexpected_compile(*args, **kwargs):
        pytest.fail('The production worker must deserialize the pinned bundle')
    monkeypatch.setattr('aegisav.yara_engine.yara_x.compile', unexpected_compile)
    candidate = runtime.build_scanner(use_yara_bundle=True).yara_engine
    for data in (pe_bytes, pe_bytes + b'AEGIS_SAFE_MARKER'):
        before, after = reference.scan(data), candidate.scan(data)
        before.pop('elapsed_ms'); after.pop('elapsed_ms')
        assert before == after
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE_SHA256', '0' * 64)
    with pytest.raises(ValueError, match='digest'):
        runtime.build_scanner(use_yara_bundle=True)
    monkeypatch.delenv('AEGISAV_YARA_BUNDLE_SHA256')
    with pytest.raises(ValueError, match='together'):
        runtime.build_scanner(use_yara_bundle=True)


def test_bundle_builder_binds_selected_profile(tmp_path):
    from experiments.yara_bundle import build_bundle
    from test_yara_rules import META
    rules, metadata = make_rules(tmp_path)
    extra = rules / 'course'
    extra.mkdir()
    extra_id = 'Generic_Bytes_CourseMarker'
    (extra / 'course.yar').write_text(RULE.replace(META['rule_id'], extra_id), encoding='utf-8')
    (extra / 'metadata.json').write_text(json.dumps([dict(META, rule_id=extra_id)]), encoding='utf-8')
    bundle = tmp_path / 'course.bundle'
    digest = build_bundle(rules, metadata, bundle, extra_dirs=(extra,))
    candidate = load_yara_engine(rules, metadata, extra_dirs=(extra,), compiled_file=bundle, compiled_sha256=digest)
    assert len(candidate.metadata) == 2
    with pytest.raises(ValueError, match='source'):
        load_yara_engine(rules, metadata, compiled_file=bundle, compiled_sha256=digest)


@pytest.mark.parametrize('profile', ['public', 'course', 'report_candidates'])
def test_production_worker_bundle_matches_source_and_recovers_after_rejection(tmp_path, pe_bytes, monkeypatch, profile):
    import threading
    import time
    from aegisav.course_profiles import extra_dirs
    from aegisav.scan_process import ProcessScanner
    from aegisav.tasks import ScanStopped
    from experiments.compare_scan_latency import normalized
    from experiments.yara_bundle import build_bundle
    root = Path(__file__).resolve().parents[2]
    rules = root / 'rules/yara'
    bundle = tmp_path / 'worker.bundle'
    digest = build_bundle(rules, rules / 'metadata.json', bundle, extra_dirs=extra_dirs(rules, profile))
    monkeypatch.setenv('AEGISAV_RULE_PROFILE', profile)
    monkeypatch.setenv('AEGISAV_MODEL_DIR', str(tmp_path / 'unconfigured-model'))
    monkeypatch.delenv('AEGISAV_YARA_BUNDLE', raising=False)
    monkeypatch.delenv('AEGISAV_YARA_BUNDLE_SHA256', raising=False)
    runner = ProcessScanner()
    def scan(cancel=None):
        return runner.scan(pe_bytes, cancel or threading.Event(), time.monotonic() + 30)
    reference = normalized(scan())
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE', str(bundle))
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE_SHA256', '0' * 64)
    with pytest.raises(ValueError, match='digest'):
        scan()
    assert runner.healthy and runner.active_pid is None
    monkeypatch.setenv('AEGISAV_YARA_BUNDLE_SHA256', digest)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanStopped) as caught:
        scan(cancel)
    assert caught.value.status == 'cancelled'
    assert runner.healthy and runner.active_pid is None
    assert normalized(scan()) == reference


def test_experiment_worker_uses_declared_backend_and_explicit_ssdeep_mode(tmp_path):
    from experiments.yara_bundle import worker_command
    package = tmp_path / 'backend/aegisav'
    package.mkdir(parents=True)
    (package / '__init__.py').write_text('')
    (package / 'scan_process.py').write_text('MAX_REPORT=1024\ndef contain_worker(): pass\n')
    (package / 'runtime.py').write_text(
        'import os\nclass Scanner:\n def scan(self,data): return {"source":"declared-snapshot",'
        '"ssdeep_mode":os.environ["AEGISAV_SSDEEP_BACKEND"]}\n'
        'def build_scanner(): return Scanner()\n')
    completed = subprocess.run(worker_command(tmp_path, sys.executable), input=b'inert control',
        capture_output=True, timeout=10, env=dict(os.environ, AEGISAV_SSDEEP_BACKEND='unrecognized'))
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {'report': {'source': 'declared-snapshot', 'ssdeep_mode': 'python'}}


def test_comparison_rejects_conflicting_candidate_modes_before_scanning(tmp_path):
    root = Path(__file__).resolve().parents[2]
    command = [sys.executable, '-B', '-m', 'experiments.compare_task_latency',
               '--baseline-root', str(tmp_path / 'missing-backend'), '--output', str(tmp_path / 'result.json'),
               '--native-candidate', '--candidate-yara-bundle', str(tmp_path / 'bundle'),
               '--candidate-yara-sha256', '0' * 64]
    completed = subprocess.run(command, cwd=root, capture_output=True, timeout=10)
    assert completed.returncode != 0
    assert b'separate comparisons' in completed.stderr
