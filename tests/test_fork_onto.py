"""CLI layout batch 3: ``tine fork RUN --onto MODEL`` is ``tine fork RUN --onto-model MODEL``.

The canonical spelling is rewritten to the rebase parser before parsing, so both
spellings reach one handler and, on the same inputs, write the same run and
print the same ``--json`` (``"command": "rebase"``); only ``rebase`` warns.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import Run, StepKind, cli
from opentine.commands import groups
from opentine.commands.rewrites import expand
from opentine.repository import Repo


@pytest.fixture
def repo(tmp_path, monkeypatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    store = Repo.init(tmp_path)
    run = Run(id="base0001", model_info="m-old")
    for index in range(3):
        run.add_step(StepKind.model, {"text": str(index)}, {"text": "ok"})
    store.put_run(run, ref="heads/main")
    return tmp_path


def _json(capsys, argv: list[str]) -> dict:
    cli.main(argv)
    return json.loads(capsys.readouterr().out)


def test_fork_onto_and_rebase_write_the_same_run(repo, capsys, monkeypatch) -> None:
    monkeypatch.delenv("OPENTINE_NO_DEPRECATION", raising=False)
    tail = ["--from-step", "2", "--prompt", "p", "--json"]
    new = _json(capsys, ["fork", "heads/main", "--onto", "m-new", *tail])
    old = _json(capsys, ["fork", "heads/main", "--onto", "m-new", *tail])
    assert new == old and new["command"] == "rebase"
    assert Repo.open(repo).read_ref(new["ref"]) == new["run_id"]


def test_the_rewrite_maps_only_the_onto_flag() -> None:
    assert groups.rewrite(["fork", "r1", "--onto=m", "--ref", "x"]) == [
        "rebase", "r1", "--onto-model=m", "--ref", "x",
    ]  # fmt: skip
    assert groups.rewrite(["fork", "r1", "--from-step", "2"]) == ["fork", "r1", "--from-step", "2"]
    assert groups.rewrite(["fork", "r1", "--", "--onto"]) == ["fork", "r1", "--", "--onto"]


def test_only_the_new_spelling_parses(capsys) -> None:
    assert cli.parse(["fork", "r1", "--onto", "m"])[1].command == "rebase"
    assert capsys.readouterr().err == ""
    with pytest.raises(SystemExit) as refused:
        cli.parse(["rebase", "r1", "--onto-model", "m"])
    assert refused.value.code == 2
    assert "`tine rebase` was removed in 0.99.16; use `tine fork --onto`" in capsys.readouterr().err


def test_leading_global_flags_do_not_stop_the_rewrite() -> None:
    def head(*argv: str) -> list[str]:
        return expand(cli._build_parser(), list(argv))[1]

    assert head("--fips", "fork", "r1", "--onto", "m") == [
        "--fips", "rebase", "r1", "--onto-model", "m",
    ]  # fmt: skip
    assert head("--format", "4", "--no-compress", "fork", "r1", "--onto=m") == [
        "--format", "4", "--no-compress", "rebase", "r1", "--onto-model=m",
    ]  # fmt: skip
    assert head("--fips", "fork", "r1") == ["--fips", "fork", "r1"]
    _, args = cli.parse(["--fips", "fork", "r1", "--onto", "m", "--from-step", "1"])
    assert args.command == "rebase" and args.onto_model == "m" and args.fips
