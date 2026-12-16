"""A same-object writer racing an object install on Windows."""

from __future__ import annotations

import os

import pytest

from opentine.kernel import KernelError
from opentine.repository import _paths, _winretry


def _deny_first(monkeypatch, path, times):
    real = os.open
    left = {"n": times}

    def fake(target, flags, *args):
        if os.fspath(target) == os.fspath(path) and left["n"]:
            left["n"] -= 1
            raise PermissionError(13, "Permission denied", os.fspath(target))
        return real(target, flags, *args)

    monkeypatch.setattr(_paths.os, "open", fake)
    monkeypatch.setattr(_winretry.os, "open", fake)
    monkeypatch.setattr(_winretry, "WINDOWS", True)
    monkeypatch.setattr(_winretry, "_sleep", lambda _s: None)


def test_a_transient_sharing_violation_on_an_existing_object_is_retried(tmp_path, monkeypatch):
    path = tmp_path / "obj"
    path.write_bytes(b"same")
    _deny_first(monkeypatch, path, 3)
    assert _paths.install_verified(path, b"same", "object") is False


def test_a_persistent_denial_still_fails_closed(tmp_path, monkeypatch):
    path = tmp_path / "obj"
    path.write_bytes(b"same")
    _deny_first(monkeypatch, path, _winretry.ATTEMPTS)
    with pytest.raises(KernelError, match="cannot be safely read"):
        _paths.install_verified(path, b"same", "object")
