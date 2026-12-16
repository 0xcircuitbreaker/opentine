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
from opentine.repository._ref_retry import RefCasMismatch, RefLockContended, retry_contended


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
