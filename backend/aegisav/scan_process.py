"""Disposable static-parser process, with owned-tree termination and OS limits."""
import ctypes
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from threading import Thread
from uuid import uuid4

from .tasks import ScanStopped

MAX_REPORT = 2*1024**2


def windows_api():
    from ctypes import wintypes as w
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    for name, args, result in [
        ('CreateJobObjectW',[ctypes.c_void_p,w.LPCWSTR],w.HANDLE),
        ('OpenJobObjectW',[w.DWORD,w.BOOL,w.LPCWSTR],w.HANDLE),
        ('SetInformationJobObject',[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD],w.BOOL),
        ('AssignProcessToJobObject',[w.HANDLE,w.HANDLE],w.BOOL),
        ('GetCurrentProcess',[],w.HANDLE),('CloseHandle',[w.HANDLE],w.BOOL)]:
        function = getattr(api,name)
        function.argtypes, function.restype = args,result
    return api


def create_job(memory_bytes):
    from ctypes import wintypes as w
    class Basic(ctypes.Structure):
        _fields_ = [('process_time',ctypes.c_longlong),('job_time',ctypes.c_longlong),('flags',w.DWORD),
                    ('min_ws',ctypes.c_size_t),('max_ws',ctypes.c_size_t),('processes',w.DWORD),
                    ('affinity',ctypes.c_size_t),('priority',w.DWORD),('scheduling',w.DWORD)]
    class Extended(ctypes.Structure):
        _fields_ = [('basic',Basic),('io',ctypes.c_ulonglong*6),('process_memory',ctypes.c_size_t),
                    ('job_memory',ctypes.c_size_t),('peak_process',ctypes.c_size_t),('peak_job',ctypes.c_size_t)]
    api = windows_api()
    name = 'Local\\AegisAV-'+uuid4().hex
    handle = api.CreateJobObjectW(None,name)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = Extended()
    limits.basic.flags = 0x2000 | 0x200 | 0x8 | 0x2  # kill on close, job RAM, processes, CPU
    limits.basic.processes = 8
    limits.basic.process_time = 120*10_000_000
    limits.job_memory = memory_bytes
    if not api.SetInformationJobObject(handle,9,ctypes.byref(limits),ctypes.sizeof(limits)):
        error = ctypes.WinError(ctypes.get_last_error())
        api.CloseHandle(handle)
        raise error
    return api,handle,name


def contain_worker():
    """Run before reading PE bytes/importing parsers. Failure aborts the worker."""
    if os.name == 'nt':
        if ctypes.WinDLL('shell32').IsUserAnAdmin():
            raise RuntimeError('Static scan worker must not run elevated')
        api = windows_api()
        handle = api.OpenJobObjectW(1,False,os.environ['AEGISAV_SCAN_JOB'])
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not api.AssignProcessToJobObject(handle,api.GetCurrentProcess()):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.CloseHandle(handle)  # Only the service retains the lifetime handle.
    else:
        import resource
        if sys.platform != 'linux' or os.geteuid() == 0:
            raise RuntimeError('Static scan worker requires non-root Linux or Windows')
        if os.environ.get('AEGISAV_SCAN_SUPERVISED') != '1':
            raise RuntimeError('Linux worker requires the independent lifetime supervisor')
        memory = int(os.environ['AEGISAV_SCAN_MEMORY'])
        resource.setrlimit(resource.RLIMIT_AS,(memory,memory))
        resource.setrlimit(resource.RLIMIT_CPU,(120,120))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
        resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_REPORT,MAX_REPORT))
        os.umask(0o077)


def asset_stamp():
    """Cheap identity of the files a standby worker loads, so an edited rule or model never meets a stale worker."""
    root = Path(__file__).resolve().parents[2]
    model = Path(os.environ.get('AEGISAV_MODEL_DIR', str(root / 'models/ember2024')))
    paths = [root/'rules/hashes.json']
    for folder in (root/'rules/yara', model):
        if folder.is_dir():
            paths += [path for path in folder.rglob('*') if path.is_file() and '__pycache__' not in path.parts]
    stamp = []
    for path in sorted(paths):
        try:
            info = path.stat()
            stamp.append((str(path), info.st_mtime_ns, info.st_size))
        except OSError:
            stamp.append((str(path), None, None))
    return tuple(stamp)


class Worker:
    """One contained process for one input; closing its job ends the whole tree."""
    def __init__(self, command, env, memory_bytes, key=None):
        self.key = key
        self.process = self.output = self.writer = None
        self.job = create_job(memory_bytes) if os.name == 'nt' else None
        try:
            if self.job:
                env = dict(env, AEGISAV_SCAN_JOB=self.job[2])
            self.output = tempfile.TemporaryFile()
            command = command if os.name=='nt' else [sys.executable,'-m','aegisav.scan_supervisor',*command]
            self.process = subprocess.Popen(command,stdin=subprocess.PIPE,stdout=self.output,stderr=subprocess.DEVNULL,
                                            env=env,start_new_session=os.name!='nt',
                                            creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        except BaseException:
            self.close()
            raise

    def close(self):
        """Returns the list of cleanup steps that could not be confirmed."""
        errors = []
        process, writer = self.process, self.writer
        try:
            if self.job and not self.job[0].CloseHandle(self.job[1]):
                errors.append('job handle')
            if process:
                if os.name != 'nt':
                    try:
                        os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                if writer:
                    writer.join(timeout=2)
                    if writer.is_alive():
                        errors.append('input writer')
                if not writer or not writer.is_alive():
                    process.stdin.close()
        except Exception:
            errors.append('process termination')
        finally:
            if self.output:
                self.output.close()
        return errors


class ProcessScanner:
    include_other = False
    service_bundle = None
    standby_size = 0      # Workers kept loaded while the service runs; each still handles one input.
    standby_active = False

    @contextmanager
    def service_rules(self, engine):
        with self._service_bundle(engine):
            self.standby_active = self.standby_size > 0
            try:
                self._refill()
                yield
            finally:
                self.standby_active = False
                self._discard_standby()

    @contextmanager
    def _service_bundle(self, engine):
        # Explicit pins (even incomplete ones) must still go through runtime validation.
        from .yara_engine import YaraEngine
        if (not isinstance(engine, YaraEngine) or os.getenv('AEGISAV_AUTO_YARA_BUNDLE', '1') != '1'
                or 'AEGISAV_YARA_BUNDLE' in os.environ or 'AEGISAV_YARA_BUNDLE_SHA256' in os.environ):
            yield
            return
        with tempfile.TemporaryDirectory(prefix='aegisav-rules-') as directory:
            path = Path(directory) / 'rules.bundle'
            bundle = (str(path), engine.write_bundle(path))
            workers = (self, *getattr(self, 'non_pe_pair', ()))
            for worker in workers:
                worker.service_bundle = bundle
            try:
                yield
            finally:
                for worker in workers:
                    worker.service_bundle = None

    @classmethod
    def for_static_service(cls):
        # Freeze the advertised scope and worker arguments together at startup.
        value = os.getenv('AEGISAV_INCLUDE_OTHER', '0')
        if value not in ('0', '1'):
            raise ValueError('AEGISAV_INCLUDE_OTHER must be 0 or 1')
        runner = cls([sys.executable, '-B', '-m', 'aegisav.scan_worker'])
        standby = os.getenv('AEGISAV_SCAN_STANDBY', '1' if os.name == 'nt' else '0')
        if standby not in ('0', '1', '2'):
            raise ValueError('AEGISAV_SCAN_STANDBY must be 0, 1 or 2')
        # Linux scans run under a separate lifetime supervisor and keep cold workers.
        runner.standby_size = int(standby) if os.name == 'nt' else 0
        if value == '1':
            runner.command.append('--include-other')
            runner.include_other = True
        workers = os.getenv('AEGISAV_NON_PE_WORKERS', '1')
        if workers not in ('1', '2'):
            raise ValueError('AEGISAV_NON_PE_WORKERS must be 1 or 2')
        if workers == '2':
            runner.non_pe_pair = tuple(cls(runner.command.copy(), runner.memory_bytes // 2) for _ in range(2))
        return runner

    def __init__(self, command=None, memory_bytes=2*1024**3):
        self.command = command or [sys.executable,'-m','aegisav.scan_worker']
        self.memory_bytes = memory_bytes
        self.active_pid = None
        self.healthy = True
        self.standby = []

    def _environment(self):
        env = os.environ.copy()
        if self.service_bundle is not None:
            env['AEGISAV_YARA_BUNDLE'], env['AEGISAV_YARA_BUNDLE_SHA256'] = self.service_bundle
        for key in list(env):
            if any(word in key.upper() for word in ('TOKEN','PASSWORD','SECRET','AUTH_KEY','API_KEY')) or key == 'AEGISAV_TASK_DB':
                env.pop(key,None)
        env['AEGISAV_SCAN_PARENT'] = str(os.getpid())
        env['AEGISAV_SCAN_MEMORY'] = str(self.memory_bytes)
        env['PYTHONPATH'] = str(Path(__file__).resolve().parents[1])
        for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
            env[key] = '1'
        return env

    def _standby_key(self, env):
        return tuple(self.command), self.memory_bytes, tuple(sorted(env.items())), asset_stamp()

    def _refill(self):
        """Best effort: without a standby worker the next scan simply starts cold."""
        if not self.standby_active or not self.healthy:
            return
        try:
            env = self._environment()
            key = self._standby_key(env)
            while len(self.standby) < self.standby_size:
                self.standby.append(Worker([*self.command, '--standby'], env, self.memory_bytes, key))
        except Exception:
            pass

    def _discard_standby(self):
        workers, self.standby = self.standby, []
        for worker in workers:
            if worker.close():
                self.healthy = False

    def _take_standby(self, env):
        """Hand out an unused, still running worker that loaded exactly the current configuration."""
        if not self.standby:
            return None
        key = self._standby_key(env)
        while self.standby:
            worker = self.standby.pop(0)
            if worker.key == key and worker.process.poll() is None:
                return worker
            if worker.close():
                self.healthy = False
        return None

    def scan(self, data, cancel, deadline):
        if not self.healthy:
            raise RuntimeError('Scan worker cleanup previously failed; restart and inspect resources')
        env = self._environment()
        worker = self._take_standby(env) or Worker(self.command, env, self.memory_bytes)
        process, output = worker.process, worker.output
        try:
            self.active_pid = process.pid
            failures = []
            def deliver():
                try:
                    process.communicate(data)
                except Exception as error:
                    failures.append(error)
            # Windows communicate() may block while writing stdin, even with a timeout.
            writer = worker.writer = Thread(target=deliver,name='aegisav-pipe',daemon=True)
            writer.start()
            self._refill()  # The next worker loads while this one scans.
            while writer.is_alive():
                if cancel.is_set():
                    raise ScanStopped('cancelled')
                if time.monotonic() >= deadline:
                    raise ScanStopped('timed_out')
                if os.fstat(output.fileno()).st_size > MAX_REPORT:
                    raise RuntimeError('Scan worker report exceeded limit')
                writer.join(timeout=.05)
            output.seek(0)
            raw = output.read(MAX_REPORT+1)
            if failures or process.returncode != 0 or len(raw)>MAX_REPORT:
                raise RuntimeError('Scan worker exited without a complete bounded report')
            try:
                message = json.loads(raw)
            except ValueError as error:
                raise RuntimeError('Scan worker returned invalid JSON') from error
            if 'invalid' in message:
                raise ValueError(message['invalid'])
            return message['report']
        finally:
            cleanup_errors = worker.close()
            self.healthy = self.healthy and not cleanup_errors
            if not cleanup_errors:
                self.active_pid = None
            if cleanup_errors:
                raise RuntimeError('Scan worker cleanup not confirmed; further scanning disabled')
