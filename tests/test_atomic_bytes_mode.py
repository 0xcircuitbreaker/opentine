"""``atomic_write_bytes`` permissions and stale upload temp reaping."""

from __future__ import annotations

import os
import stat
import sys
import time

import pytest

from opentine._codec_io import atomic_write_bytes

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and symlinks")


@posix_only
def test_a_symlink_destination_does_not_lend_its_target_mode(tmp_path):
    real = tmp_path / "real"
    real.write_bytes(b"old")
    real.chmod(0o644)
    link = tmp_path / "link"
    link.symlink_to(real)
    atomic_write_bytes(link, b"new")
    assert not link.is_symlink()
    assert stat.S_IMODE(os.lstat(link).st_mode) == 0o600
    assert real.read_bytes() == b"old"


@posix_only
def test_a_regular_destination_keeps_its_mode(tmp_path):
    target = tmp_path / "f"
    target.write_bytes(b"old")
    target.chmod(0o640)
    atomic_write_bytes(target, b"new")
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


@posix_only
def test_an_explicit_mode_wins(tmp_path):
    target = tmp_path / "f"
    target.write_bytes(b"old")
    target.chmod(0o644)
    atomic_write_bytes(target, b"new", mode=0o600)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@posix_only
def test_fan_out_state_resaves_stay_private(tmp_path):
    from types import SimpleNamespace

    from opentine.parallel._state import State

    state = SimpleNamespace(directory=tmp_path, path=tmp_path / "state.json", data={"a": 1})
    state.path.write_bytes(b"{}")
    state.path.chmod(0o644)
    State.save(state)
    assert stat.S_IMODE(state.path.stat().st_mode) == 0o600


@posix_only
def test_a_tombstone_over_a_dangling_link_is_private(tmp_path, monkeypatch):
    from opentine.remote import _tombstone_store

    calls = []
    monkeypatch.setattr(_tombstone_store, "atomic_write_bytes", lambda *a, **k: calls.append(k))
    monkeypatch.setattr(_tombstone_store, "well_formed", lambda record: record)
    monkeypatch.setattr(_tombstone_store, "_path", lambda root, t, oid: tmp_path / "t" / oid)
    assert _tombstone_store.write(tmp_path, "acme", {"oid": "x"})
    assert calls == [{"fsync": True, "mode": 0o600}]


def test_the_upload_reaper_removes_stale_temp_files(tmp_path):
    from opentine.remote import LocalKeyProvider
    from opentine.remote._uploads import UploadRegistry

    registry = UploadRegistry(
        tmp_path / "u", LocalKeyProvider(b"u" * 32), ttl_seconds=60, max_pending=8
    )
    tenant = registry.root / "acme"
    tenant.mkdir()
    stale = tenant / ".x.json.abcd1234.tmp"
    fresh = tenant / ".y.json.abcd1234.tmp"
    stale.write_bytes(b"")
    fresh.write_bytes(b"")
    old = time.time() - 3600
    os.utime(stale, (old, old))
    registry.reap(force=True)
    assert not stale.exists()
    assert fresh.exists()
