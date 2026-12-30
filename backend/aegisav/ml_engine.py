"""Versioned static PE model registry with a bounded, disposable inference process."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import tempfile

import pefile


class WorkerCleanupError(RuntimeError):
    pass


def start_worker(command, env, output):
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output,
                            stderr=subprocess.DEVNULL, env=env)


def run_worker(command, data, timeout, env, standby=None):
    """Run one worker for one input. `standby` is an unused (process, output) pair started earlier."""
    # A regular output file avoids Windows pipe-reader threads waiting on orphaned
    # inherited handles during timeout cleanup. PE input still travels through stdin.
    process, output = standby or (None, tempfile.TemporaryFile())
    try:
        if process is None:
            process = start_worker(command, env, output)
        try:
            process.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired as original:
            cleanup_ok = True
            try:
                if os.name == 'nt':
                    # Windows venv redirectors can launch a second Python process.
                    killed = subprocess.run(['taskkill.exe', '/PID', str(process.pid), '/T', '/F'],
                                            capture_output=True, timeout=2)
                    cleanup_ok = killed.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                cleanup_ok = False
            finally:
                try:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    cleanup_ok = False
            if not cleanup_ok:
                raise WorkerCleanupError('Worker tree cleanup not confirmed') from original
            raise
        output.seek(0)
        return subprocess.CompletedProcess(command, process.returncode, output.read(16385), b'')
    finally:
        if process is not None:
            process.stdin.close()
        output.close()


def pe_scope(data):
    with pefile.PE(data=data, fast_load=True) as pe:
        machine, magic = pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic
        if (machine, magic) not in {(0x14c, 0x10b), (0x8664, 0x20b)}:
            return 'unsupported'
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directories) > 14 and (directories[14].VirtualAddress or directories[14].Size):
            return 'dot_net'
        return 'win64' if machine == 0x8664 else 'win32'


class MLEngine:
    def __init__(self, root, profile='general', python_executable=None, timeout_seconds=60):
        if profile not in {'general', 'win64_low_fpr'} or not 0 < timeout_seconds <= 120:
            raise ValueError('Unsupported ML operating policy')
        self.root = Path(root).resolve()
        self.profile = profile
        self.python_executable = python_executable or sys.executable
        self.timeout_seconds = timeout_seconds
        self.slots = threading.BoundedSemaphore(2)
        self.manifest = None
        self.ready = False
        self.engine_version = 'LightGBM/4.6.0 EMBER2024/v3'
        self.health_reason = 'model_registry_unavailable'
        self._runtime_health = None
        self._health_lock = threading.Lock()
        self._standby = None
        self.artifact_version = 'unconfigured:' + profile
        try:
            raw = (self.root / 'registry.json').read_bytes()
            if len(raw) > 16384:
                raise ValueError('Registry size limit')
            self.manifest = json.loads(raw)
            self.verify_assets()
            if profile == 'win64_low_fpr' and 'win64' not in self.manifest['models']:
                self.health_reason = 'model_profile_unavailable'
                return
            self.artifact_version = hashlib.sha256(raw).hexdigest() + ':' + profile
            self.ready = True
            self.health_reason = None
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.health_reason = 'model_registry_unavailable' if isinstance(error,FileNotFoundError) else 'model_registry_or_assets_invalid'

    def verify_assets(self):
        manifest = self.manifest
        if manifest['schema'] not in (1, 2) or manifest['feature_dim'] != 2568:
            raise ValueError('Unsupported feature schema')
        implementation = manifest.get('feature_implementation', 'upstream-v3')
        if implementation not in {'upstream-v3', 'chunked-histogram-v1'}:
            raise ValueError('Unsupported feature implementation')
        if implementation == 'chunked-histogram-v1':
            adapter = Path(__file__).with_name('ember_features.py')
            if hashlib.sha256(adapter.read_bytes()).hexdigest() != manifest['feature_adapter_sha256']:
                raise ValueError('Feature adapter digest mismatch')
        allowed = {'features.py', 'pefile_warnings.txt', 'EMBER2024_PE.model'}
        model_names = {'general'}
        if manifest['schema'] == 1:
            allowed.add('ember2024_win64_temporal_local.model')
            model_names.add('win64')
        if set(manifest['files']) != allowed or set(manifest['models']) != model_names:
            raise ValueError('Model registry asset boundary')
        for name, digest in manifest['files'].items():
            path = self.root / name
            if not path.resolve().is_relative_to(self.root) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError('Model asset digest mismatch')
        for name, scope, filename in [('general', ['win32', 'win64', 'dot_net'], 'EMBER2024_PE.model'),
                                      ('win64', ['win64'], 'ember2024_win64_temporal_local.model')]:
            if name not in model_names:
                continue
            entry = manifest['models'][name]
            if entry['scope'] != scope or entry['file'] != filename or not 0 < entry['threshold'] < 1:
                raise ValueError('Unsupported model applicability or threshold')
            if not entry['version'] or not entry['threshold_source']:
                raise ValueError('Missing model provenance')

    def assets_probe(self):
        if not self.ready:return False
        try:
            self.verify_assets()
            digest=hashlib.sha256((self.root/'registry.json').read_bytes()).hexdigest()
            return self.artifact_version==digest+':'+self.profile
        except Exception:return False

    def probe(self):
        if not self.ready:
            return False
        try:
            if not self.assets_probe():
                self.health_reason='model_registry_or_assets_changed';return False
            now=time.monotonic()
            # Process-local, short-lived deployment check; asset hashes are still checked above every time.
            with self._health_lock:
                if self._runtime_health is None or now-self._runtime_health[0]>30:
                    command=[self.python_executable,str(Path(__file__).with_name('ml_worker.py')),str(self.root),self.profile,self.artifact_version,'--health']
                    env=dict(os.environ,OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',PYTHONPATH=str(Path(__file__).resolve().parents[1]))
                    result=run_worker(command,b'',min(self.timeout_seconds,15),env)
                    good=result.returncode==0 and json.loads(result.stdout).get('status')=='ready'
                    self._runtime_health=(now,good)
            self.health_reason=None if self._runtime_health[1] else 'ml_runtime_or_model_load_unavailable'
            return self._runtime_health[1]
        except Exception:
            self.health_reason='ml_runtime_or_asset_probe_failed'
            return False

    def _result(self, status, started, reason, **fields):
        return {'engine_id': 'lightgbm', 'engine_version': 'LightGBM/4.6.0 EMBER2024/v3',
                'artifact_version': self.artifact_version, 'status': status,
                'elapsed_ms': round((time.perf_counter() - started) * 1000, 3),
                'evidence': [reason], 'reason': reason,
                'risk_signal': 'suspicious' if status == 'matched' else None,
                'score': None, 'threshold': None, 'profile': self.profile, **fields}

    def _worker(self):
        env = dict(os.environ, OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1')
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1])
        return [self.python_executable, str(Path(__file__).with_name('ml_worker.py')),
                str(self.root), self.profile, self.artifact_version], env

    def start_standby(self):
        """Load the model ahead of the next scan. The worker still sees one input and then exits.

        Only for a caller that is itself contained and disposable: its job object reaps an unused worker.
        """
        if not self.ready or self._standby is not None:
            return
        command, env = self._worker()
        output = tempfile.TemporaryFile()
        try:
            self._standby = start_worker(command + ['--standby'], env, output), output
        except OSError:
            output.close()  # The scan starts its own worker as usual.

    def _run(self, data, remaining):
        command, env = self._worker()
        standby, self._standby = self._standby, None
        if standby is not None and standby[0].poll() is not None:
            standby[0].stdin.close()
            standby[1].close()
            standby = None
        return run_worker(command, data=data, timeout=remaining, env=env,
                          **({'standby': standby} if standby is not None else {}))

    def scan(self, data):
        started = time.perf_counter()
        if not self.ready:
            return self._result('unavailable', started, self.health_reason or 'model_registry_unavailable')
        if len(data) > 64 * 1024**2:
            return self._result('error', started, 'input_size_limit')
        try:
            scope = pe_scope(data)
        except Exception:
            return self._result('error', started, 'pe_scope_parse_failed')
        if scope == 'unsupported':
            return self._result('not_applicable', started, 'unsupported_pe_architecture')
        if not self.slots.acquire(timeout=self.timeout_seconds):
            return self._result('timeout', started, 'inference_queue_timeout')
        try:
            if not self.ready:
                return self._result('unavailable', started, 'worker_disabled_restart_required')
            self.verify_assets()
            remaining = self.timeout_seconds - (time.perf_counter() - started)
            if remaining <= 0:
                return self._result('timeout', started, 'inference_queue_timeout')
            completed = self._run(data, remaining)
            if completed.returncode or len(completed.stdout) > 16384:
                return self._result('error', started, 'inference_worker_failed')
            result = json.loads(completed.stdout)
            if result['status'] not in {'matched', 'no_match', 'error', 'unavailable'}:
                raise ValueError('Unexpected worker status')
            return self._result(result.pop('status'), started, result.pop('reason'), **result)
        except subprocess.TimeoutExpired:
            return self._result('timeout', started, 'inference_deadline_exceeded')
        except WorkerCleanupError:
            self.ready = False
            return self._result('error', started, 'worker_cleanup_unconfirmed_restart_required')
        except Exception:
            return self._result('error', started, 'model_integrity_or_inference_failed')
        finally:
            self.slots.release()
