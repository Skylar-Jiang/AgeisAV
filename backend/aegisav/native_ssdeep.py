"""Explicit, integrity-checked native SSDeep backend; Python stays the default."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys


class NativeBackendError(RuntimeError):
    pass


class NativeSSDeep:
    def __init__(self, root):
        try:
            root = Path(root).resolve()
            self.linux = sys.platform == 'linux'
            filename = 'aegisav_ssdeep.so' if self.linux else 'aegisav_ssdeep.dll'
            manifest_path = root / 'manifest.json'
            if manifest_path.stat().st_size > 4096:
                raise ValueError('Manifest size limit')
            manifest = json.loads(manifest_path.read_bytes())
            if (manifest['schema'] != 1 or manifest['abi'] != 1 or
                    manifest['file'] != filename):
                raise ValueError('Unsupported native manifest')
            path = root / manifest['file']
            if path.is_symlink() or not 1 <= path.stat().st_size <= 1024**2:
                raise ValueError('Native asset path/size limit')
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest != manifest['sha256']:
                raise ValueError('Native asset digest mismatch')
            if ctypes.sizeof(ctypes.c_void_p) != 8:
                raise ValueError('Native backend requires a 64-bit process')
            if self.linux:
                if data[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<HH', data, 16) != (3, 62):
                    raise ValueError('Native Linux backend requires an x86-64 ELF shared object')
            else:
                pe_offset = struct.unpack_from('<I', data, 0x3c)[0]
                if (data[:2] != b'MZ' or data[pe_offset:pe_offset + 4] != b'PE\0\0' or
                        struct.unpack_from('<H', data, pe_offset + 4)[0] != 0x8664 or
                        struct.unpack_from('<H', data, pe_offset + 24)[0] != 0x20b or os.name != 'nt'):
                    raise ValueError('Native Windows backend requires x64 PE32+')
            self.path, self.digest, self.function = path, digest, None
            self.engine_version = 'native-ssdeep/abi1+' + digest[:16]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, struct.error) as error:
            raise NativeBackendError('Requested native SSDeep failed integrity/ABI verification') from error

    def _load(self):
        try:
            if self.linux:
                if os.geteuid() == 0:
                    raise ValueError('Native parser requires an unprivileged worker')
                for path in (self.path, *self.path.parents):
                    info = path.stat()
                    if info.st_uid != 0 or info.st_mode & 0o022 or path.is_symlink():
                        raise ValueError('Native Linux asset and its parent directories must be root-controlled')
                load_options = {}
            else:
                self._require_windows_worker()
                # Absolute reviewed asset; dependencies resolve only in System32.
                load_options = {'winmode': 0x00000800}
            if hashlib.sha256(self.path.read_bytes()).hexdigest() != self.digest:
                raise ValueError('Native asset changed before loading')
            library = ctypes.CDLL(str(self.path), **load_options)
            abi = library.aegisav_ssdeep_abi
            abi.argtypes, abi.restype = [], ctypes.c_uint32
            if abi() != 1:
                raise ValueError('Native ABI mismatch')
            function = library.aegisav_ssdeep
            function.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
            function.restype = ctypes.c_int
            self.library = library
            self.function = function
        except (OSError, ValueError, KeyError, AttributeError) as error:
            raise NativeBackendError('Native SSDeep worker containment/ABI verification failed') from error

    @staticmethod
    def _require_windows_worker():
        from ctypes import wintypes as w
        from .scan_process import windows_api

        job_name = os.environ.get('AEGISAV_SCAN_JOB')
        if not job_name or ctypes.WinDLL('shell32').IsUserAnAdmin():
            raise ValueError('Native parser requires an unelevated disposable worker')
        api = windows_api()
        job = api.OpenJobObjectW(4, False, job_name)
        if not job:
            raise ValueError('Owned worker Job missing')
        try:
            member = w.BOOL()
            api.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]
            api.IsProcessInJob.restype = w.BOOL
            if not api.IsProcessInJob(api.GetCurrentProcess(), job, ctypes.byref(member)) or not member.value:
                raise ValueError('Worker is not contained in its owned Job')
        finally:
            api.CloseHandle(job)

    def hash(self, data):
        if not isinstance(data, bytes) or len(data) > 16 * 1024**2:
            raise NativeBackendError('Native SSDeep input budget/type')
        if self.function is None:
            self._load()
        output = ctypes.create_string_buffer(128)
        length = self.function(data, len(data), output, len(output))
        if not 0 <= length < len(output) or len(output.value) != length:
            raise NativeBackendError('Native SSDeep output budget')
        try:
            return output.value.decode('ascii')
        except UnicodeError as error:
            raise NativeBackendError('Native SSDeep output encoding') from error


def select_backend(root):
    mode = os.environ.get('AEGISAV_SSDEEP_BACKEND', 'python')
    if mode == 'python':
        return None
    if mode != 'native':
        raise NativeBackendError('Unsupported SSDeep backend')
    return NativeSSDeep(Path(root) / 'native')
