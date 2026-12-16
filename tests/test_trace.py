"""OPENTINE_TRACE writes JSON lines for CAS attempts, lock waits, retries and gc (CRIT-4).

Every event here is forced deterministically (a callback that moves the ref,
an attempt that raises a set number of times); nothing depends on timing.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from opentine import Repo
from opentine._trace import KINDS
from opentine.repository._gc import gc
from opentine.repository._ref_retry import (
    RefCasMismatch,
    RefLockContended,
    retry_contended,
    update_ref_rebase,
)


def _events(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _exercise(repo: Repo) -> None:
    first = repo.put("blob", b"one")
    repo.update_ref("tags/t", first, expected_old=None)
    with pytest.raises(RefCasMismatch):
        repo.update_ref("tags/t", first, expected_old=None)
    moved = {"done": False}

    def rebase(current):
        if not moved["done"]:  # a concurrent writer moves the ref once
            moved["done"] = True
            repo.update_ref("tags/t", repo.put("blob", b"other"), expected_old=current)
        return repo.put("blob", f"{current}+".encode("ascii"))

    repo.update_ref_rebase("tags/t", rebase)
    left = {"n": 2}

    def attempt():
        if left["n"]:
            left["n"] -= 1
            raise RefLockContended("held")
        return "ok"

    assert retry_contended(attempt) == "ok"
    gc(repo)


def test_trace_to_a_file_records_every_event_kind(tmp_path, monkeypatch):
    sink = tmp_path / "trace.jsonl"
    monkeypatch.setenv("OPENTINE_TRACE", str(sink))
    _exercise(Repo.init(tmp_path / "repo"))
    events = _events(sink)
    assert {e["event"] for e in events} == set(KINDS)
    outcomes = {e["outcome"] for e in events if e["event"] == "cas"}
    assert {"ok", "mismatch"} <= outcomes
    assert [e["attempt"] for e in events if e["event"] == "lock_wait"] == [1, 2]
    assert any(e["event"] == "retry" and e["reason"] == "mismatch" for e in events)
    assert all(isinstance(e["pid"], int) and "ts" in e for e in events)


def test_trace_1_writes_to_stderr_and_unset_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("OPENTINE_TRACE", "1")
    _exercise(Repo.init(tmp_path / "a"))
    lines = capsys.readouterr().err.splitlines()
    assert {json.loads(line)["event"] for line in lines} == set(KINDS)
    monkeypatch.delenv("OPENTINE_TRACE")
    _exercise(Repo.init(tmp_path / "b"))
    assert capsys.readouterr().err == ""


def test_importing_opentine_gives_its_logger_hierarchy_a_null_handler():
    code = (
        "import logging, opentine\n"
        "hs = logging.getLogger('opentine').handlers\n"
        "assert any(isinstance(h, logging.NullHandler) for h in hs), hs\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_a_missing_stderr_never_fails_the_traced_operation(monkeypatch):
    from opentine import _trace

    monkeypatch.setenv("OPENTINE_TRACE", "1")
    monkeypatch.setattr(sys, "stderr", None)
    _trace.event("cas", ref="x", outcome="ok")


def test_a_relative_sink_is_ignored(tmp_path, monkeypatch):
    from opentine import _trace

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_TRACE", "trace.jsonl")
    _trace.event("cas", ref="x", outcome="ok")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(not hasattr(__import__("os"), "mkfifo"), reason="needs FIFOs")
def test_a_fifo_sink_without_a_reader_is_skipped_not_waited_on(tmp_path, monkeypatch):
    import os

    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    monkeypatch.setenv("OPENTINE_TRACE", str(fifo))
    import builtins

    def blocking_open(*args, **kwargs):
        raise AssertionError("a blocking open() waits forever for a FIFO reader")

    monkeypatch.setattr(builtins, "open", blocking_open)
    opened = []
    real = os.open
    monkeypatch.setattr(os, "open", lambda p, f, *a: opened.append(f) or real(p, f, *a))
    from opentine import _trace

    _trace.event("cas", ref="x", outcome="ok")  # a blocking open would never return
    assert opened and opened[0] & os.O_NONBLOCK


def test_the_last_losing_retry_round_says_it_gave_up(tmp_path, monkeypatch):
    sink = tmp_path / "trace.jsonl"
    monkeypatch.setenv("OPENTINE_TRACE", str(sink))
    repo = Repo.init(tmp_path / "repo")
    repo.update_ref("tags/t", repo.put("blob", b"one"), expected_old=None)

    def rebase(current):
        repo.update_ref("tags/t", repo.put("blob", f"{current}!".encode()), expected_old=current)
        return repo.put("blob", b"mine")

    with pytest.raises(RefCasMismatch):
        update_ref_rebase(repo, "tags/t", rebase, attempts=2)
    retries = [e for e in _events(sink) if e["event"] == "retry"]
    assert [(e["attempt"], e.get("gave_up", False)) for e in retries] == [(1, False), (2, True)]


def test_an_inline_gc_auto_is_one_gc_event_marked_auto(tmp_path, monkeypatch):
    from opentine.repository import _auto_gc

    sink = tmp_path / "trace.jsonl"
    monkeypatch.setenv("OPENTINE_TRACE", str(sink))
    monkeypatch.setenv("OPENTINE_AUTO_PACK", "0")
    repo = Repo.init(tmp_path / "repo", compression="zlib")
    for i in range(3):
        repo.put("blob", f"loose {i}".encode())
    monkeypatch.setattr(_auto_gc, "threshold", lambda base: 2)
    with _auto_gc.collecting():
        _auto_gc.note(repo.path)
        (report,) = _auto_gc.run_pending()
    assert report["ran"] is True, report
    gcs = [e for e in _events(sink) if e["event"] == "gc"]
    assert len(gcs) == 1 and gcs[0]["auto"] is True and gcs[0]["packed"] == report["packed"]
