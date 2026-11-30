"""Pico residente acumulado do processo atual em bytes."""

import sys
from pathlib import Path

METHODS = {
    "win32": "GetProcessMemoryInfo / PeakWorkingSetSize (bytes)",
    "linux": "/proc/self/status: VmHWM (KiB convertidos em bytes)",
}


def _peak_working_set() -> int:
    import ctypes
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    get_current_process = ctypes.WinDLL("kernel32").GetCurrentProcess
    get_current_process.restype = wintypes.HANDLE

    get_memory_info = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    get_memory_info.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ProcessMemoryCounters),
        wintypes.DWORD,
    ]
    get_memory_info.restype = wintypes.BOOL

    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    if not get_memory_info(get_current_process(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.PeakWorkingSetSize


def peak_rss_bytes() -> int:
    if sys.platform == "win32":
        return _peak_working_set()
    if sys.platform == "linux":
        # VmHWM acompanha o espaço de memória criado pelo exec do worker.
        with Path("/proc/self/status").open("rb") as status:
            for line in status:
                if line.startswith(b"VmHWM:"):
                    return int(line.split()[1]) * 1024
        raise RuntimeError("VmHWM ausente em /proc/self/status.")
    raise RuntimeError("O benchmark de memória requer Windows ou Linux.")
