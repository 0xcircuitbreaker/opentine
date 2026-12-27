"""A pack replaced while another process lists the packs is never read as "missing"."""

from __future__ import annotations

import contextlib
import os

import pytest

from opentine.repository import Repo, _pack_scan
from opentine.repository._gc import gc
from opentine.repository._packs import PackSet


class _Entry:
    """A directory entry whose file is removed before it is inspected."""

    def __init__(self, entry: os.DirEntry) -> None:
        self.name = entry.name

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        raise FileNotFoundError(self.name)


@pytest.fixture
def packed(tmp_path):
    repo = Repo.init(tmp_path / "r")
    oid = repo.put("blob", b"kept")
    reader = PackSet(repo.path)
    reader.refresh()  # a live recorder: it listed the packs before this one appeared
    gc(repo, min_age=0)
    assert not repo._object_path(oid).exists()
    return repo, oid, reader


@pytest.mark.parametrize("fault", ["listed then gone", "neither pack listed"])
def test_an_interrupted_listing_is_read_again(packed, monkeypatch, fault) -> None:
    repo, oid, reader = packed
    scandir, passes = os.scandir, []

    @contextlib.contextmanager
    def racing(path):
        passes.append(path)
        with scandir(path) as stream:
            if len(passes) > 1:
                yield stream
            elif fault == "listed then gone":
                yield [_Entry(entry) for entry in stream]
            else:
                yield []

    monkeypatch.setattr(_pack_scan.os, "scandir", racing)
    assert reader.locate(oid) is not None
    assert len(passes) >= 2


def test_a_quiet_directory_is_listed_once(packed, monkeypatch) -> None:
    repo, oid, reader = packed
    os.utime(repo.path / "packs", (1_000_000_000, 1_000_000_000))
    calls = []
    scandir = os.scandir
    monkeypatch.setattr(_pack_scan.os, "scandir", lambda p: calls.append(p) or scandir(p))
    assert reader.locate(oid) is not None
    assert len(calls) == 1


def test_no_packs_directory_means_no_packs(tmp_path) -> None:
    assert _pack_scan.scan_packs(tmp_path / "absent") == ()


def test_a_directory_that_never_settles_is_an_error_not_an_absence(packed, monkeypatch) -> None:
    monkeypatch.setattr(_pack_scan, "_once", lambda directory: None)
    with pytest.raises(OSError, match="kept changing"):
        _pack_scan.scan_packs(packed[0].path / "packs")
