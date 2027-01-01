"""Commands that read .tine_runs say so next to a repository, and rewind reads both."""

from __future__ import annotations

import json

import pytest

import opentine.cli as cli
from opentine._hook_protocol import normalize, record
from opentine.graph import Run
from opentine.repo import Repo
from opentine.repository._holds import add


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path)
    for text in ("one\n", "two\n"):
        payload = {"session_id": "s", "hook_event_name": "PostToolUse", "tool_name": "Write",
                   "tool_input": {"file_path": "new.py", "content": text}}  # fmt: skip
        ref = record(repo, normalize(payload), "claude-code")["ref"]
    (tmp_path / "new.py").write_bytes(b"two\n")  # byte-exact: no CRLF translation on Windows
    return repo, ref


@pytest.mark.parametrize(
    "argv", [["who"], ["touched", "--path", "**/new.py"], ["blame", "new.py:1"]], ids=lambda a: a[0]
)
def test_an_empty_store_beside_a_repository_says_which_store_was_read(work, capsys, argv):
    cli.main(["agent", *argv])
    assert "add --repo ." in " ".join(capsys.readouterr().err.split())
    cli.main(["agent", *argv, "--repo", "."])
    assert capsys.readouterr().err == ""


def test_no_hint_without_a_repository_or_with_runs(tmp_path, monkeypatch, capsys, work):
    (tmp_path / ".tine_runs").mkdir(exist_ok=True)
    Run(run_id="r", model_info="m").save(tmp_path / ".tine_runs" / "r.tine")
    cli.main(["agent", "who"])
    assert capsys.readouterr().err == ""


def test_rewind_reads_a_run_of_the_repository(work, tmp_path, capsys):
    repo, ref = work
    cli.main(["rewind", f"{ref}@0", "--json"])
    assert [row["path"] for row in json.loads(capsys.readouterr().out)["restore"]] == ["new.py"]
    cli.main(["rewind", f"{repo.read_ref(ref)}@0", "--repo", ".", "--apply"])
    assert (tmp_path / "new.py").read_text(encoding="utf-8") == "one\n"
    with pytest.raises(SystemExit):
        cli.main(["rewind", "heads/none@0"])
    assert "No run matches heads/none" in capsys.readouterr().err


def test_rewind_refuses_a_run_its_repository_holds(work, tmp_path, capsys):
    repo, ref = work
    add(repo, ref)
    elsewhere = tmp_path / "tree"
    elsewhere.mkdir()
    with pytest.raises(SystemExit):
        cli.main(["rewind", f"{ref}@0", "--repo", ".", "--root", "tree", "--apply", "--force"])
    assert "is held" in capsys.readouterr().err
