"""Linux course batches: preload trusted code once, then fork one disposable child per input.

The server only copies input bytes. Parsing happens in a child with the same
limits as the one-shot workers, which is killed at the deadline or with its server.
"""
import ctypes
import json
import os
from pathlib import Path
import queue
import select
import signal
import struct
import subprocess
import sys
import threading
import time

from .ml_engine import MLEngine
from .native_ssdeep import NativeBackendError

MAX_INPUT = 64 * 1024**2
MAX_REPLY = 16384
MEMORY = 1536 * 1024**2
REQUEST = struct.Struct('!Qd')
REPLY = struct.Struct('!BI')
OK, FAILED, TIMEOUT = 0, 1, 2


def _read_exact(fd, size, deadline=None):
    data = bytearray()
    while len(data) < size:
        if deadline is not None and not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError
        part = os.read(fd, min(size - len(data), 1024**2))
        if not part:
            raise EOFError
        data += part
    return bytes(data)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _child(handler, data, output):
    code = 1
    try:
        ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
        os.dup2(os.open(os.devnull, os.O_RDWR), 0)
        os.dup2(0, 1)  # A compromised parser cannot forge later replies.
        os.dup2(0, 2)
        reply = json.dumps(handler(data), allow_nan=False).encode()
        if len(reply) <= MAX_REPLY:
            _write_all(output, reply)
            code = 0
    except BaseException:
        pass
    os._exit(code)


def _evaluate(handler, data, seconds):
    readable, writable = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(readable)
        _child(handler, data, writable)
    os.close(writable)
    deadline = time.monotonic() + seconds
    reply = bytearray()
    outcome = OK
    try:
        while len(reply) <= MAX_REPLY:
            if not select.select([readable], [], [], max(0, deadline - time.monotonic()))[0]:
                outcome = TIMEOUT
                break
            part = os.read(readable, MAX_REPLY + 1)
            if not part:
                break
            reply += part
    finally:
        os.close(readable)
        if outcome == TIMEOUT or len(reply) > MAX_REPLY:
            os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
    if outcome == OK and (status or len(reply) > MAX_REPLY):
        outcome = FAILED
    return outcome, bytes(reply) if outcome == OK else b''


def _ml_handler(root, profile, artifact):
    from . import ml_worker
    from .ml_engine import pe_scope
    root = Path(root)
    registry, failure = ml_worker.verified_registry(root, profile, artifact)
    if failure:
        return lambda data: failure
    names = {ml_worker.select_model(profile, scope) for scope in ('win32', 'win64')}
    models = {name: ml_worker.load_model(registry, root, name) for name in names}
    import signify.authenticode  # noqa: F401  Import before the child limits apply.

    def handle(data):
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
        scope = pe_scope(data)
        selected = ml_worker.select_model(profile, scope)
        try:
            return ml_worker.predict(registry, selected, scope, *models[selected], data)
        except Exception:
            return {'status': 'error', 'reason': 'feature_extraction_or_prediction_failed'}
    return handle


def _ssdeep_handler():
    from .native_ssdeep import select_backend
    from .scan_process import contain_worker
    os.environ.update(AEGISAV_SCAN_SUPERVISED='1', AEGISAV_SCAN_MEMORY=str(MEMORY))
    backend = select_backend(Path(__file__).resolve().parents[2])

    def handle(data):
        contain_worker()
        return backend.hash(data)
    return handle


def serve(handler):
    import gc
    gc.collect()
    gc.freeze()  # Keep preloaded pages shared with every child.
    while True:
        try:
            size, seconds = REQUEST.unpack(_read_exact(0, REQUEST.size))
            if size > MAX_INPUT or not 0 < seconds <= 120:
                return
            data = _read_exact(0, size)
        except EOFError:
            return
        outcome, reply = _evaluate(handler, data, seconds)
        _write_all(1, REPLY.pack(outcome, len(reply)) + reply)


class ForkServer:
    """One request at a time. Any protocol failure discards the server process."""
    def __init__(self, *arguments, python=None):
        self.command = [python or sys.executable, '-B', '-m', 'aegisav.course_forkserver', *map(str, arguments)]
        self.process = None
        self.lock = threading.Lock()

    def close(self):
        process, self.process = self.process, None
        if process is not None:
            process.kill()
            process.wait(timeout=10)
            process.stdin.close()
            process.stdout.close()

    def request(self, data, seconds):
        with self.lock:
            if self.process is None or self.process.poll() is not None:
                self.close()
                env = dict(os.environ, OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1',
                           PYTHONPATH=os.pathsep.join(filter(None, [str(Path(__file__).resolve().parents[1]),
                                                                    os.environ.get('PYTHONPATH')])))
                self.process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.DEVNULL, env=env, bufsize=0)
            deadline = time.monotonic() + seconds
            try:
                _write_all(self.process.stdin.fileno(), REQUEST.pack(len(data), seconds))
                _write_all(self.process.stdin.fileno(), data)
                output = self.process.stdout.fileno()
                # The server enforces the child deadline. Allow it a moment to reply.
                outcome, size = REPLY.unpack(_read_exact(output, REPLY.size, deadline + 5))
                if size > MAX_REPLY:
                    raise ValueError('Oversized worker reply')
                return outcome, _read_exact(output, size, deadline + 5)
            except TimeoutError:
                self.close()
                return TIMEOUT, b''
            except (OSError, EOFError, ValueError):
                self.close()
                return FAILED, b''


class ForkPool:
    """Last-in first-out, so a serial scan only ever starts one server."""
    def __init__(self, size, *arguments, python=None):
        self.servers = queue.LifoQueue()
        for _ in range(size):
            self.servers.put(ForkServer(*arguments, python=python))

    def request(self, data, seconds):
        server = self.servers.get()
        try:
            return server.request(data, seconds)
        finally:
            self.servers.put(server)


class CourseML(MLEngine):
    """Same registry checks, limits, model and threshold as the one-shot engine."""
    pool = None

    def scan(self, data):
        if self.pool is None and self.ready:
            with self._health_lock:
                self.pool = self.pool or ForkPool(2, 'ml', self.root, self.profile, self.artifact_version,
                                                  python=self.python_executable)
        return super().scan(data)

    def _run(self, data, remaining):
        outcome, reply = self.pool.request(data, remaining)
        if outcome == TIMEOUT:
            raise subprocess.TimeoutExpired('ml-forkserver', remaining)
        return subprocess.CompletedProcess('ml-forkserver', outcome, reply, b'')


class CourseSSDeep:
    """Run the reviewed native hash in a contained child, as its loader requires."""
    def __init__(self, backend):
        self.engine_version = backend.engine_version
        self.pool = ForkPool(2, 'ssdeep')

    def hash(self, data):
        outcome, reply = self.pool.request(data, 30)
        if outcome != OK:
            raise NativeBackendError('Contained SSDeep worker failed')
        return json.loads(reply)


if __name__ == '__main__':
    serve(_ml_handler(*sys.argv[2:5]) if sys.argv[1] == 'ml' else _ssdeep_handler())
