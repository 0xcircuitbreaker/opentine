"""What a new user meets first: ``tine log`` before a repository, and output sent to a file."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

import pytest
from rich.table import Table

from opentine import Run, StepKind, cli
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
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(console, "_width", 40)
    console.print("word " * 30, highlight=False)
    assert max(map(len, capsys.readouterr().out.splitlines())) <= 40


@pytest.mark.parametrize("switch", ["FORCE_COLOR", "TTY_COMPATIBLE"])
def test_a_colour_switch_does_not_wrap_a_file(tmp_path, switch):
    command = "cat " + "/srv/long folder name" * 12
    run = Run(id="a", model_info="mock/" + "m" * 90)
    run.add_step(StepKind.tool, {"name": "sh", "arguments": {"cmd": command}})
    run.save(tmp_path / "a.tine")
    env = {**os.environ, "TTY_COMPATIBLE": "", "COLUMNS": "80", "PYTHONUTF8": "1", switch: "1"}
    done = subprocess.run(
        [sys.executable, "-m", "opentine.cli", "show", "a.tine"],
        capture_output=True, text=True, encoding="utf-8", check=True, env=env)  # fmt: skip
    shown = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout)
    assert f"sh(cmd={command})" in shown
    assert any("m" * 90 in line and "cost=" in line for line in shown.splitlines())


def test_a_table_in_a_file_keeps_whole_cells(monkeypatch, capsys):
    monkeypatch.setattr(console, "_width", 40)
    table = Table("model")
    table.add_row("m" * 90)
    console.print(table)
    assert "m" * 90 in capsys.readouterr().out


def test_the_init_hint_is_for_this_folder_only(tmp_path, capsys):
    (tmp_path / "other").mkdir()
    for path, hinted in ((".", True), ("other", False)):
        with pytest.raises(SystemExit):
            cli.main(["record", "--repo", path, "--", "true"])
        said = capsys.readouterr().err
        assert f"no .tine repository from {path}" in said and ("`tine init`" in said) is hinted


def test_every_way_to_log_this_folder_names_the_saved_runs(tmp_path, capsys):
    _saved(tmp_path)
    (tmp_path / "other").mkdir()
    for extra in (["--follow"], ["--repo", "./"], ["--repo", str(tmp_path)]):
        with pytest.raises(SystemExit):
            cli.main(["log", *extra])
        assert "`tine log --legacy`" in capsys.readouterr().err, extra
    with pytest.raises(SystemExit):
        cli.main(["log", "--repo", "other"])
    assert "--legacy" not in capsys.readouterr().err


def test_proxy_messages_keep_a_path_whole(capsys, monkeypatch):
    from opentine.commands.mcp_proxy import err

    monkeypatch.setattr(err, "_width", 40)
    err.print("mcp-proxy: saved to /" + "deep-folder-" * 12)
    assert "deep-folder-" * 12 in capsys.readouterr().err


def test_verify_shows_the_start_of_the_digest(tmp_path):
    _saved(tmp_path)
    done = subprocess.run(
        [sys.executable, "-m", "opentine.cli", "verify", ".tine_runs/a.tine"],
        capture_output=True, text=True, encoding="utf-8", check=True)  # fmt: skip
    shown = done.stdout.split("sha256:", 1)[1].split()[0]
    assert len(shown) == 12 and set(shown) <= set("0123456789abcdef")
