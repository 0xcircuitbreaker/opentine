"""A link in a repository never decides where a state file or a cache is written."""

from __future__ import annotations

import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest

from opentine import _safe_write
from opentine._canon import atomic_write_text
from opentine._codec_io import atomic_write_bytes
from opentine.kernel import KernelError
from opentine.repository import Repo
from opentine.repository._paths import atomic_bytes, durable_directory

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs symlinks")

WRITERS = {
    "write_bytes": lambda p: _safe_write.write_bytes(p, b"x"),
    "write_text": lambda p: _safe_write.write_text(p, "x"),
    "open_file": lambda p: _safe_write.open_file(p, "w").close(),
    "append": lambda p: _safe_write.open_file(p, "ab").close(),
    "connect": lambda p: _safe_write.connect(p).close(),
    "make_dir": lambda p: _safe_write.make_dir(p / "sub"),
    "atomic_write_text": lambda p: atomic_write_text(p, "x"),
    "atomic_write_bytes": lambda p: atomic_write_bytes(p, b"x"),
}


@pytest.fixture(params=["worktree", "bare"])
def store(request, tmp_path) -> Path:
    if request.param == "bare":
        return Path(Repo.init(tmp_path / "bare", bare=True).path)
    return Path(Repo.init(tmp_path / "work").path)


@pytest.mark.parametrize("name", WRITERS)
@pytest.mark.parametrize("where", ["file", "folder", "outer folder"])
def test_a_link_in_a_repository_is_refused(store, tmp_path, name, where):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "state").write_bytes(b"mine")
    if where == "file":
        (store / "kept").mkdir()
        target = store / "kept" / "state"
        target.symlink_to(outside / "state")
    elif where == "folder":
        (store / "kept").symlink_to(outside)
        target = store / "kept" / "state"
    else:
        (store / "kept").symlink_to(tmp_path)
        target = store / "kept" / "outside" / "state"
    with pytest.raises(KernelError):
        WRITERS[name](target)
    assert [p.name for p in outside.iterdir()] == ["state"]
    assert (outside / "state").read_bytes() == b"mine"


@pytest.mark.parametrize("write", [lambda p: atomic_bytes(p / "x", b"1"), durable_directory])
def test_the_repository_writers_refuse_a_linked_folder(store, tmp_path, write):
    (tmp_path / "outside").mkdir()
    (store / "kept").symlink_to(tmp_path / "outside")
    with pytest.raises(KernelError):
        write(store / "kept" / "sub")
    assert not list((tmp_path / "outside").iterdir())


def test_a_linked_repository_folder_is_refused(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / ".tine").symlink_to(tmp_path / "outside")
    with pytest.raises(KernelError):
        _safe_write.write_bytes(tmp_path / ".tine" / "state", b"x")


def test_a_database_side_file_may_not_be_a_link(store, tmp_path):
    (tmp_path / "journal").write_bytes(b"mine")
    (store / "x.sqlite-journal").symlink_to(tmp_path / "journal")
    with pytest.raises(KernelError):
        _safe_write.connect(store / "x.sqlite")


def test_a_write_keeps_the_mode_and_leaves_no_staged_file(store):
    path = store / "state"
    _safe_write.write_bytes(path, b"1")
    plain = store / "plain"
    plain.write_bytes(b"")
    assert path.stat().st_mode == plain.stat().st_mode
    path.chmod(0o640)
    _safe_write.write_text(path, "a\nb", newline="\n")
    assert path.read_bytes() == b"a\nb" and path.stat().st_mode & 0o777 == 0o640
    assert not [p for p in store.iterdir() if p.name.endswith(".tmp")]


def test_a_path_the_user_names_outside_a_repository_may_be_a_link(tmp_path):
    (tmp_path / "real").write_bytes(b"")
    (tmp_path / "out").symlink_to(tmp_path / "real")
    _safe_write.write_bytes(tmp_path / "out", b"x")
    assert (tmp_path / "real").read_bytes() == b"x"
    _safe_write.write_bytes(os.devnull, b"x")


#: ``(argv, state)``: a command and the file or folder below ``.tine`` it writes.
CASES = [
    (["stats"], "query"),
    (["stats"], "query/links.sqlite"),
    (["transcripts", "cluster"], "query"),
    (["transcripts", "cluster"], "transcripts"),
    (["query", "SELECT 1"], "query/index.sqlite"),
    (["search", "b", "--rebuild-index"], "index"),
]


def _run(cwd: Path, argv: list[str]) -> None:
    from opentine import cli

    try:
        cli.main([*argv])
    except SystemExit:
        pass


def _outside(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    with closing(sqlite3.connect(outside / "mine.sqlite")) as db, db:
        db.executescript("CREATE TABLE links (a); INSERT INTO links VALUES (1);")
    return outside


@pytest.mark.parametrize("argv, state", CASES, ids=lambda v: v if isinstance(v, str) else v[0])
def test_a_command_does_not_write_through_a_linked_cache(tmp_path, monkeypatch, argv, state):
    from opentine import Run, StepKind

    repo = Repo.init(tmp_path / "work")
    run = Run()
    run.add_step(StepKind.think, {"a": 1}, {"b": 2})
    repo.put_run(run, ref="heads/main")
    outside = _outside(tmp_path)
    before = (outside / "mine.sqlite").read_bytes()
    link = Path(repo.path) / state
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside if "." not in link.name else outside / "mine.sqlite")
    monkeypatch.chdir(tmp_path / "work")
    _run(tmp_path / "work", argv)
    assert [p.name for p in outside.iterdir()] == ["mine.sqlite"]
    assert (outside / "mine.sqlite").read_bytes() == before
