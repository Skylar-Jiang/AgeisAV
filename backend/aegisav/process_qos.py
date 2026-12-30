"""Windows may run windowless child processes in its power-saving mode (EcoQoS), on slow cores."""
import os


def request_full_speed():
    """Opt this process out of power throttling. Best effort: only speed depends on it, never a result."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        from ctypes import wintypes as w
        api = ctypes.WinDLL('kernel32')
        api.GetCurrentProcess.restype = w.HANDLE
        api.SetProcessInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        # PROCESS_POWER_THROTTLING_STATE: version 1, control execution speed, throttling off.
        state = (w.ULONG * 3)(1, 1, 0)
        return bool(api.SetProcessInformation(api.GetCurrentProcess(), 4, state, ctypes.sizeof(state)))
    except (OSError, AttributeError):
        return False  # Windows versions without this setting.
