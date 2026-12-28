"""Structured ``--json`` for agent-facing leaves, and the coverage gate (0.99.12).

RSI-7: ``init``, ``clone``, ``record``, ``fork``, ``resume``, ``reset`` and the
``remote`` verbs wrote their human text inside the fallback ``output`` string.
Each now writes its own object, checked here against its published schema, and
``record --json`` sends the recorded program's stdout to stderr so stdout is
one JSON document.

CLI-5: a parser walk -- every real leaf has its own ``--json`` or is on the
exemption list in ``tests/json_exemptions.py``, and that list may only shrink.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pytest

from opentine import Run, RunStatus, StepKind, cli
from opentine import schemas as _schemas
from opentine.commands.parser import _build_parser
from opentine.repository import Repo
from tests.json_exemptions import EXEMPT

#: Leaves without an object of their own (47 when the gate landed). It may only fall,
#: or grow by a server that has no result to print (`mcp serve`).
FALLBACK_CEILING = 9
AGENT_LEAVES = ("init", "clone", "record", "fork", "resume", "reset", "remote add",
                "remote remove", "remote rename", "remote ls")  # fmt: skip


def _leaves() -> dict[str, argparse.ArgumentParser]:
    """Every real leaf parser (group rewrite stubs, built without ``-h``, skipped)."""
    found: dict[str, argparse.ArgumentParser] = {}
    seen: set[int] = set()

    def walk(parser: argparse.ArgumentParser, path: tuple[str, ...]) -> None:
        if id(parser) in seen:
            return
        seen.add(id(parser))
        kids = [(name, child) for action in parser._actions
                if isinstance(action, argparse._SubParsersAction)
                for name, child in action.choices.items()]  # fmt: skip
        if not kids and path and "-h" in parser._option_string_actions:
            found[" ".join(path)] = parser
        for name, child in kids:
            walk(child, (*path, name))

    walk(_build_parser(), ())
    return found


def _fallback() -> set[str]:
    """Leaves on the text wrapper, or whose stdout is an agent hook's protocol."""
    return {
        name
        for name, p in _leaves().items()
        if p.get_default("json_fallback") or p.get_default("json_protocol") is True
    }


def test_every_leaf_has_its_own_json_or_is_exempt():
    added = sorted(_fallback() - set(EXEMPT))
    assert not added, f"give these leaves their own --json (or exempt them): {added}"


def test_the_exemption_list_only_shrinks():
    stale = sorted(set(EXEMPT) - _fallback())
    assert not stale, f"these leaves have their own --json now; drop them from EXEMPT: {stale}"
    assert len(_fallback()) <= FALLBACK_CEILING, "the fallback count may only fall"


def test_every_exemption_says_why():
    assert all(len(why) > 20 for why in EXEMPT.values())


def test_the_agent_facing_leaves_left_the_fallback():
    leaves = _leaves()
    for name in AGENT_LEAVES:
        assert "--json" in leaves[name]._option_string_actions, name
        assert not leaves[name].get_default("json_fallback"), name


def _object(capsys, argv: list[str], command: str) -> dict:
    capsys.readouterr()
    try:
        cli.main([*argv, "--json"])
    except SystemExit as exc:
        assert not exc.code, exc.code
    out = capsys.readouterr().out
    document = json.loads(out)
    assert document["command"] == command and "output" not in document, document
    assert _schemas.COMMAND_SCHEMAS[command] == f"tine-cli-{command}-1"
    assert _schemas.validate_output(document) == [], document
    return document


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    return tmp_path


def test_init_json_names_the_repository(home, capsys):
    document = _object(capsys, ["init", "fresh"], "init")
    assert Path(document["path"]) == Repo.open(home / "fresh").path
    assert document["bare"] is False and document["auto"] is False


def test_clone_json_names_the_clone(home, capsys, monkeypatch):
    from opentine import repo_cli

    monkeypatch.setattr(repo_cli, "clone", lambda remote, path, **_: Repo.init(path))
    document = _object(capsys, ["clone", "https://tine.example/r", "dest"], "clone")
    assert document["remote"] == "https://tine.example/r" and document["ref"] == "heads/main"


def test_reset_and_remote_json(home, capsys):
    store = Repo.init(home)
    run = Run(id="base0001", model_info="m")
    run.add_step(StepKind.model, {"text": "a"}, {"text": "ok"})
    store.put_run(run, ref="heads/main")
    main = store.read_ref("heads/main")
    document = _object(capsys, ["reset", "heads/feature", main], "reset")
    assert document == {"command": "reset", "repo": str(store.path), "ref": "heads/feature",
                        "old": None, "new": main}  # fmt: skip
    added = _object(capsys, ["remote", "add", "origin", "https://tine.example/r"], "remote")
    assert added["action"] == "add" and added["remotes"]["origin"]["url"].endswith("/r")
    renamed = _object(capsys, ["remote", "rename", "origin", "up"], "remote")
    assert list(renamed["remotes"]) == ["up"]
    assert _object(capsys, ["remote", "ls"], "remote")["remotes"] == renamed["remotes"]
    assert _object(capsys, ["remote", "remove", "up"], "remote")["remotes"] == {}


def _saved(home: Path, *, resumable: bool = False) -> Path:
    run = Run(id="legacy01", model_info="m/1", user_prompt="p")
    if resumable:
        run.manifest.update({"kind": "opentine-native", "model": {"name": "m/1"}, "resume": True})
    for index in range(2):
        run.add_step(StepKind.model, {"text": f"s{index}"}, {"result": "r"}, model_info="m/1")
    run.status = RunStatus.completed
    path = home / "legacy.tine"
    run.save(path)
    return path


def test_fork_json_names_the_fork(home, capsys):
    path = _saved(home)
    step = Run.load(path).steps[0].id
    argv = ["fork", str(path), "--from-step", step, "--save", "f.tine"]
    document = _object(capsys, argv, "fork")
    assert document["forked_from"] == "legacy01" and document["from_step"] == step
    assert Run.load(home / "f.tine").id == document["run_id"]


def test_resume_json_names_the_run(home, capsys):
    path = _saved(home, resumable=True)
    document = _object(capsys, ["resume", str(path)], "resume")
    assert document["steps"] == 2 and document["signature_removed"] is False


def test_record_json_sends_the_programs_stdout_to_stderr(home, capfd):
    program = [sys.executable, "-c", "print('child-says-hello')"]
    capfd.readouterr()
    with pytest.raises(SystemExit) as exc:
        cli.main(["record", "--save", "r.tine", "--json", "--", *program])
    assert exc.value.code == 0
    out, err = capfd.readouterr()
    document = json.loads(out)  # exactly one JSON document, nothing else
    assert "child-says-hello" in err and "child-says-hello" not in out
    assert document["command"] == "record" and document["exit_code"] == 0
    assert _schemas.validate_output(document) == []
    assert Run.load(home / "r.tine").id == document["run_id"]
