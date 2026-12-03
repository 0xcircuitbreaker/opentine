"""_winshare's Windows path, run on any OS against a fake kernel32 and msvcrt."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
import types
from ctypes import wintypes

import pytest

from opentine.repository import _winshare

_INVALID = wintypes.HANDLE(-1).value
_ERRNO = {2: errno.ENOENT, 3: errno.ENOENT, 5: errno.EACCES, 32: errno.EACCES}


class _Fn:
    def __init__(self, impl):
        self.impl, self.calls = impl, []

    def __call__(self, *args):
        self.calls.append(args)
        return self.impl(*args)


class _Kernel32:
    def __init__(self, handle=1234, lock_ok=True):
        self.CreateFileW = _Fn(lambda *a: handle)
        self.CloseHandle = _Fn(lambda h: 1)
        self.LockFileEx = _Fn(lambda *a: int(lock_ok))
        self.UnlockFileEx = _Fn(lambda *a: int(lock_ok))


@pytest.fixture
def fake(monkeypatch):
    state = types.SimpleNamespace(kernel32=_Kernel32(), last_error=0, opened=[])

    def windll(name, use_last_error=False):
        assert name == "kernel32" and use_last_error
        return state.kernel32

    def win_error(code):  # what ctypes.WinError does on Windows, errno-mapped
        return OSError(_ERRNO.get(code, errno.EIO), f"WinError {code}")

    msvcrt = types.ModuleType("msvcrt")
    msvcrt.open_osfhandle = lambda h, mode: state.opened.append((h, mode)) or 7
    msvcrt.get_osfhandle = lambda fd: 4321
    monkeypatch.setitem(sys.modules, "msvcrt", msvcrt)
    monkeypatch.setattr(ctypes, "WinDLL", windll, raising=False)
    monkeypatch.setattr(ctypes, "WinError", win_error, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: state.last_error, raising=False)
    monkeypatch.setattr(_winshare, "WINDOWS", True)
    return state


def _assert_prototypes(k):
    dword = wintypes.DWORD
    assert k.CreateFileW.restype is wintypes.HANDLE
    assert len(k.CreateFileW.argtypes) == 7
    assert k.CloseHandle.restype is wintypes.BOOL
    assert k.CloseHandle.argtypes == [wintypes.HANDLE]
    assert k.LockFileEx.restype is wintypes.BOOL
    assert k.LockFileEx.argtypes == [wintypes.HANDLE, dword, dword, dword, dword, ctypes.c_void_p]
    assert k.UnlockFileEx.restype is wintypes.BOOL
    assert k.UnlockFileEx.argtypes == [wintypes.HANDLE, dword, dword, dword, ctypes.c_void_p]


def test_open_read_fd_shares_everything_and_keeps_flags(fake):
    assert _winshare.open_read_fd("ref", 0x4000) == 7
    _assert_prototypes(fake.kernel32)
    (call,) = fake.kernel32.CreateFileW.calls
    assert call[0] == "ref" and call[2] == 0x7
    handle, mode = fake.opened[0]
    assert handle == 1234 and mode & 0x4000
    inherit = getattr(os, "O_NOINHERIT", 0)
    assert mode & inherit == inherit


@pytest.mark.parametrize(
    ("code", "kind"), [(2, FileNotFoundError), (3, FileNotFoundError), (5, PermissionError)]
)
def test_create_failure_maps_to_oserror_subclass(fake, code, kind):
    fake.kernel32 = _Kernel32(handle=_INVALID)
    fake.last_error = code
    with pytest.raises(kind):
        _winshare.open_read_fd("ref")
    assert fake.kernel32.CloseHandle.calls == []


def test_open_osfhandle_failure_closes_handle(fake):
    sys.modules["msvcrt"].open_osfhandle = lambda h, mode: (_ for _ in ()).throw(OSError("x"))
    with pytest.raises(OSError):
        _winshare.open_read_fd("ref")
    assert fake.kernel32.CloseHandle.calls == [(1234,)]


def test_lock_and_unlock_pass_raw_handle(fake):
    _winshare.lock_exclusive(3)
    _winshare.unlock(3)
    _assert_prototypes(fake.kernel32)
    assert fake.kernel32.LockFileEx.calls[0][:5] == (4321, 0x2, 0, 1, 0)
    assert fake.kernel32.UnlockFileEx.calls[0][:4] == (4321, 0, 1, 0)


@pytest.mark.parametrize("call", [_winshare.lock_exclusive, _winshare.unlock])
def test_lock_failure_raises(fake, call):
    fake.kernel32 = _Kernel32(lock_ok=False)
    fake.last_error = 5
    with pytest.raises(PermissionError):
        call(3)
