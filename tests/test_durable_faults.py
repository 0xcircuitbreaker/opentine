"""Fault injection on every step of the shared durable-write helpers (``repository._durable``).

Each writer runs once to count its ``fdopen``, ``fsync``, ``replace`` and ``link``
calls, then once more per call with that call failing: an I/O error, or an
interrupt. Afterwards the target holds its old bytes or its new ones, nothing is left
in the way of a retry, no descriptor leaked, and the retry lands.
"""

from __future__ import annotations

import errno
import os
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import pytest

from opentine import Run
from opentine._safe_write import write_bytes
from opentine.kernel import KernelError
from opentine.repository import Repo, _durable, _reflog
from opentine.repository._durable import move_into_place, open_new, put_back, staged
from opentine.repository._paths import atomic_bytes
from opentine.repository._ref_txn import recover
from opentine.repository._write_batch import publish_pack

STEPS = ("fdopen", "fsync", "replace", "link")
FAILURES = (OSError(errno.ENOSPC, "no space left on device"), KeyboardInterrupt())


class Case(NamedTuple):
    write: Callable[[], object]
    #: What a reader sees; one of *allowed* whatever failed, the last once it succeeds.
    read: Callable[[], object]
    allowed: tuple[object, ...]


def _files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _file(tmp: Path) -> Case:
    target = tmp / "objects" / "ab" / "file"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"old")
    return Case(lambda: atomic_bytes(target, b"new"), lambda: _files(target.parent),
                ({"file": b"old"}, {"file": b"new"}))  # fmt: skip


def _state(tmp: Path) -> Case:
    target = tmp / ".tine" / "state.json"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"old")
    return Case(lambda: write_bytes(target, b"new"), lambda: _files(target.parent),
                ({"state.json": b"old"}, {"state.json": b"new"}))  # fmt: skip


def _pack(tmp: Path) -> Case:
    tmp.mkdir()
    name, body, index = "a" * 64, b"body", b"index"
    whole = {f"{name}.tpk": body, f"{name}.tidx": index}
    # The body alone is an unpublished pack: no reader sees it and gc reaps it.
    return Case(lambda: publish_pack(tmp, name, body, index), lambda: _files(tmp / "packs"),
                ({}, {f"{name}.tpk": body}, whole))  # fmt: skip


def _refs(tmp: Path) -> tuple[Repo, str, str]:
    repo = Repo.init(tmp / "r", compression="none")
    old, new = (repo.put_run(Run(id=n, model_info="mock/m", user_prompt=n)).run_id for n in "xy")
    for name in ("heads/a", "heads/b"):
        repo.update_ref(name, old)
    return repo, old, new


def _one_ref(tmp: Path) -> Case:
    repo, old, new = _refs(tmp)

    def read() -> object:
        litter = [name for name in _files(repo.path) if name.endswith(".lock")]
        return repo.read_ref("heads/a"), litter

    return Case(lambda: repo.update_ref("heads/a", new), read, ((old, []), (new, [])))


def _two_refs(tmp: Path) -> Case:
    repo, old, new = _refs(tmp)

    def write() -> None:
        now = repo.read_ref("heads/a")
        repo.update_refs([("heads/a", new, now), ("heads/b", new, now)])

    def read() -> object:
        recover(repo.path)  # what the next writer does first
        litter = [n for n in _files(repo.path) if n.endswith(".lock") or n.startswith("txn/")]
        return repo.read_ref("heads/a"), repo.read_ref("heads/b"), litter

    return Case(write, read, ((old, old, []), (new, new, [])))


def _rotation(tmp: Path) -> Case:
    log = tmp / "logs" / "heads" / "a"
    log.parent.mkdir(parents=True)
    log.write_bytes(b"row 1\nrow 2\n")
    return Case(lambda: _reflog._rotate(log, 12, b"row 3\n"), lambda: _files(log.parent),
                ({"a": b"row 1\nrow 2\n"}, {"a": b"row 1\nrow 2\nrow 3\n"}))  # fmt: skip


CASES = {"file": _file, "state": _state, "pack": _pack, "ref": _one_ref, "refs": _two_refs,
         "rotation": _rotation}  # fmt: skip


def _watch_full_syncs(patch: pytest.MonkeyPatch) -> None:
    """Send full syncs through ``os.fsync``, which the tests replace; macOS has its own call."""
    patch.setattr(_durable, "full_fsync", lambda fd: os.fsync(fd))


class Faults:
    """Counts each call in :data:`STEPS`; fails the *at*-th call of *step*."""

    def __init__(self, patch: pytest.MonkeyPatch, step: str = "", at: int = 0,
                 error: BaseException | None = None) -> None:  # fmt: skip
        self.counts = dict.fromkeys(STEPS, 0)
        self.unowned: list[int] = []  # descriptors whose fdopen failed, until closed
        real_close = os.close

        def close(fd: int) -> None:
            real_close(fd)
            if fd in self.unowned:
                self.unowned.remove(fd)

        patch.setattr(os, "close", close)
        _watch_full_syncs(patch)
        for name in STEPS:
            real = getattr(os, name)

            def call(*args: object, _name: str = name, _real=real, **kwargs: object) -> object:
                if _name == "fdopen" and "w" not in args[1]:
                    return _real(*args, **kwargs)  # a reader
                self.counts[_name] += 1
                if _name == step and self.counts[_name] == at:
                    if _name == "fdopen":
                        self.unowned.append(args[0])
                    raise error
                return _real(*args, **kwargs)

            patch.setattr(os, name, call)


@pytest.mark.parametrize("name", CASES)
def test_a_failure_at_any_step_leaves_old_or_new_and_a_retry_lands(tmp_path, name):
    with pytest.MonkeyPatch.context() as patch:
        case = CASES[name](tmp_path / "counted")
        counted = Faults(patch)
        case.write()
    assert case.read() == case.allowed[-1]
    assert counted.counts["fdopen"] and counted.counts["fsync"] and counted.counts["replace"]
    for step, calls in counted.counts.items():
        for at in range(1, calls + 1):
            for kind, error in enumerate(FAILURES):
                where = f"{step} {at}, {type(error).__name__}"
                case = CASES[name](tmp_path / f"{step}-{at}-{kind}")
                with pytest.MonkeyPatch.context() as patch:
                    faults = Faults(patch, step, at, error)
                    try:
                        case.write()
                    except (OSError, KeyboardInterrupt, ValueError):
                        pass
                assert not faults.unowned, f"{where}: leaked a descriptor"
                assert case.read() in case.allowed, where
                case.write()
                assert case.read() == case.allowed[-1], f"{where}: the retry did not land"


def test_put_back_never_replaces_a_newer_copy(tmp_path):
    aside, path = tmp_path / "aside", tmp_path / "path"
    aside.write_bytes(b"moved")
    put_back(aside, path)
    assert _files(tmp_path) == {"path": b"moved"}
    aside.write_bytes(b"moved")
    path.write_bytes(b"written since")
    put_back(aside, path)
    assert _files(tmp_path) == {"path": b"written since"}


def test_put_back_keeps_the_file_when_it_cannot_link(tmp_path, monkeypatch):
    aside = tmp_path / "aside"
    aside.write_bytes(b"moved")

    def link(source, target):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "link", link)
    with pytest.raises(PermissionError):
        put_back(aside, tmp_path / "path")
    assert _files(tmp_path) == {"aside": b"moved"}


@pytest.mark.parametrize("write", [atomic_bytes, lambda path, data: _reflog._rotate(path, 2, data)])
def test_a_staging_file_already_gone_does_not_hide_the_failure(tmp_path, monkeypatch, write):
    target = tmp_path / "a"
    target.write_bytes(b"x\n" * 3)
    real_unlink = os.unlink

    def gone(path, *args, **kwargs):
        real_unlink(path, *args, **kwargs)
        raise FileNotFoundError(errno.ENOENT, "already gone", str(path))

    def full(_fd):
        raise OSError(errno.ENOSPC, "no space left on device")

    monkeypatch.setattr(os, "fsync", full)
    _watch_full_syncs(monkeypatch)
    monkeypatch.setattr(os, "unlink", gone)  # Windows cannot remove the open file itself
    with pytest.raises(OSError) as failed:
        write(target, b"y\n")
    assert failed.value.errno == errno.ENOSPC
    assert _files(tmp_path) == {"a": b"x\n" * 3}


def test_every_step_refuses_a_folder_that_is_a_link(tmp_path):
    outside, folder = tmp_path / "outside", tmp_path / "r" / ".tine" / "logs"
    outside.mkdir()
    folder.parent.mkdir(parents=True)
    try:
        folder.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create links")
    source = tmp_path / "staged"

    for step in (
        lambda: open_new(folder / "a"),
        lambda: staged(folder, "a", b"x"),
        lambda: put_back(source, folder / "a"),
        lambda: move_into_place(str(source), folder / "a"),  # last: it removes the staged file
        lambda: write_bytes(folder / "a", b"x"),
    ):
        source.write_bytes(b"x")
        with pytest.raises(KernelError, match="symlink"):
            step()
        assert _files(outside) == {}
