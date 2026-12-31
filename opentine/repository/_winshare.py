"""Windows file handles that do not starve concurrent writers.

Two Windows behaviours made contended repository and server locks serialise
badly enough to stall:

* Python's ``open``/``os.open`` never pass ``FILE_SHARE_DELETE``, so while any
  process merely *reads* a ref (or a lock owner's stamp), the writer's
  ``os.replace``/``unlink`` of that file fails with a sharing violation and sits
  in :mod:`._winretry`'s backoff while still holding the ref lock. Sixteen
  writers each polling the ref keep that window open almost continuously.
  :func:`open_read_fd` opens for reading with full sharing, so a reader never
  blocks a replace or unlink (it keeps reading the bytes it opened, as on POSIX).
* ``msvcrt.locking`` only polls; a waiter sleeping between polls loses every
  race to a holder that re-takes the lock at once. :func:`lock_exclusive` waits
  in the kernel (``LockFileEx``), which grants the lock to queued waiters.

Off Windows both fall back to the plain POSIX calls.
"""

from __future__ import annotations

import ctypes
import importlib
import os
import sys
from ctypes import wintypes
from typing import Any

WINDOWS = os.name == "nt"
_os_open = os.open  # bound once, so tests that watch os.open see only plain opens

_GENERIC_READ = 0x80000000
_SHARE_ALL = 0x1 | 0x2 | 0x4  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_LOCKFILE_EXCLUSIVE_LOCK = 0x2


#: ``WinDLL``, ``WinError`` and ``get_last_error`` exist on Windows only.
_win: Any = ctypes


def _kernel32() -> Any:  # pragma: no cover - Windows only
    kernel32 = _win.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    dword = wintypes.DWORD
    kernel32.LockFileEx.restype = wintypes.BOOL
    kernel32.LockFileEx.argtypes = [wintypes.HANDLE, dword, dword, dword, dword, ctypes.c_void_p]
    kernel32.UnlockFileEx.restype = wintypes.BOOL
    kernel32.UnlockFileEx.argtypes = [wintypes.HANDLE, dword, dword, dword, ctypes.c_void_p]
    return kernel32


def _msvcrt() -> Any:  # pragma: no cover - Windows only
    return importlib.import_module("msvcrt")


def open_read_fd(path: os.PathLike[str] | str, flags: int = 0) -> int:
    """A read-only descriptor for ``path`` that never blocks its replace or unlink."""
    return _shared_open(path, os.O_RDONLY | flags)


def _platform_open(path: os.PathLike[str] | str, flags: int) -> int:
    if not WINDOWS:
        return _os_open(path, flags)
    return _windows_open(path, flags)  # pragma: no cover - Windows only


def _windows_open(path: os.PathLike[str] | str, flags: int) -> int:  # pragma: no cover
    kernel32 = _kernel32()
    handle = kernel32.CreateFileW(
        os.fspath(path),
        _GENERIC_READ,
        _SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == wintypes.HANDLE(-1).value:
        error = _win.get_last_error()
        raise _win.WinError(error)  # 2/3 -> FileNotFoundError, 5/32 -> PermissionError
    try:
        mode = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
        fd: int = _msvcrt().open_osfhandle(handle, mode | flags)
        return fd
    except BaseException:
        kernel32.CloseHandle(handle)
        raise


# The one seam every shared read goes through, on every platform: tests replace it
# to inject sharing errors or to tell shared opens from plain ones.
_shared_open = _platform_open


def _overlapped() -> ctypes.Structure:  # pragma: no cover - Windows only
    class Overlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    return Overlapped()


def lock_exclusive(fd: int) -> None:
    """Block until this process holds the exclusive lock on ``fd``'s first byte."""
    if sys.platform != "win32" and not WINDOWS:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    kernel32 = _kernel32()  # pragma: no cover
    handle = _msvcrt().get_osfhandle(fd)  # pragma: no cover
    overlapped = _overlapped()  # pragma: no cover
    # No LOCKFILE_FAIL_IMMEDIATELY: the kernel queues this waiter. Locking a byte
    # past end of file is allowed, so the lock file never needs content.
    ok = kernel32.LockFileEx(  # pragma: no cover
        handle, _LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ctypes.byref(overlapped)
    )
    if not ok:  # pragma: no cover
        raise _win.WinError(_win.get_last_error())


def unlock(fd: int) -> None:
    if sys.platform != "win32" and not WINDOWS:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
        return
    kernel32 = _kernel32()  # pragma: no cover
    overlapped = _overlapped()  # pragma: no cover
    handle = _msvcrt().get_osfhandle(fd)  # pragma: no cover
    if not kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(overlapped)):  # pragma: no cover
        raise _win.WinError(_win.get_last_error())
