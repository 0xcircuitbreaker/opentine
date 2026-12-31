"""What a new user meets first: ``tine log`` before a repository, and output sent to a file."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from opentine import Run, cli
from opentine.commands import hook
from opentine.commands.common import console


def _saved(tmp_path):
    Run(id="a", model_info="mock/m", user_prompt="hi").save(tmp_path / ".tine_runs" / "a.tine")


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    (tmp_path / ".tine_runs").mkdir()
    monkeypatch.chdir(tmp_path)


def test_log_without_a_repository_names_the_saved_runs_and_init(tmp_path, capsys):
    _saved(tmp_path)
    with pytest.raises(SystemExit) as left:
        cli.main(["log", "--json"])
    error = json.loads(capsys.readouterr().out)["error"]
    assert left.value.code == error["exit_code"] == 1 and error["code"] == "no_repository"
    assert "`tine init`" in error["message"] and "`tine log --legacy`" in error["message"]
    cli.main(["log", "--legacy"])  # the command it names works here


def test_log_does_not_name_saved_runs_there_are_not(capsys):
    with pytest.raises(SystemExit):
        cli.main(["log"])
    said = capsys.readouterr().err
    assert "`tine init`" in said and "--legacy" not in said


def test_output_to_a_file_is_not_cut_at_a_width(tmp_path, capsys):
    path = str(tmp_path / ("long folder " * 12))
    row = {"agent": "codex", "state": "preview", "path": path, "hooks": {"command": path}}
    hook._show(row, "install", None)
    first, _, body = capsys.readouterr().out.partition("\n")
    assert first == f"# Would write {path}"
    assert json.loads(body) == {"command": path}


def test_a_terminal_still_wraps_at_its_width(capsys, monkeypatch):
    monkeypatch.setattr(console, "_force_terminal", True)
    monkeypatch.setattr(console, "_width", 40)
    console.print("word " * 30, highlight=False)
    assert max(map(len, capsys.readouterr().out.splitlines())) <= 40


def test_verify_shows_the_start_of_the_digest(tmp_path):
    _saved(tmp_path)
    done = subprocess.run(
        [sys.executable, "-m", "opentine.cli", "verify", ".tine_runs/a.tine"],
        capture_output=True, text=True, encoding="utf-8", check=True)  # fmt: skip
    shown = done.stdout.split("sha256:", 1)[1].split()[0]
    assert len(shown) == 12 and set(shown) <= set("0123456789abcdef")
