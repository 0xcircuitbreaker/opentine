"""Every command of ``tests/cli_refusals.py`` refuses, says why, and changes nothing."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
from pathlib import Path

import pytest

from opentine import cli
from tests.cli_refusals import BARE, REFUSALS
from tests.hostile import fixture, verdict

pytestmark = [
    pytest.mark.filterwarnings("ignore::UserWarning"),
    pytest.mark.skipif(not fixture.HAS_GIT, reason="git is not installed"),
]
#: Indexes and locks a command may refresh before it refuses, and the log of commands.
DERIVED = (".tine-remote", ".tine/alerts", ".tine/index", ".tine/log", ".tine/query",
           ".tine_runs/actions.sqlite", ".tine_runs/index.json")  # fmt: skip
CASES = [pytest.param(leaf, as_json, id=f"{leaf}-{'json' if as_json else 'text'}")
         for leaf in sorted(REFUSALS) for as_json in (False, True)
         if not (as_json and leaf in BARE)]  # fmt: skip


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    home, here = tmp_path_factory.mktemp("home"), os.getcwd()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("HOME", str(home))
        patch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
        tree = tmp_path_factory.mktemp("template") / "w"
        try:
            fixture.build(tree, noise="x")
        finally:
            os.chdir(here)
    (tree / "null.json").write_text("null")
    return tree


@pytest.fixture
def box(template, tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home" / name.lower()))
    for name in ("TINE_REMOTE_TOKEN", "TINE_KMS_KEY", "OPENTINE_AGENT_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "RUNS_DIR", Path(".tine_runs"))
    shutil.copytree(template, tmp_path / "w")
    monkeypatch.chdir(tmp_path / "w")
    return tmp_path / "w"


def _tine(capsys, argv: list[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    code: object = 0
    try:
        cli.main(argv)
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, str):  # what the interpreter does with it
            print(code, file=sys.stderr)
            code = 1
    captured = capsys.readouterr()
    return int(code or 0), captured.out, captured.err


def _plain(text: str) -> str:
    """One line, with Windows' own words for a missing file put as Python's."""
    missing = "[WinError 2] The system cannot find the file specified"
    return " ".join(text.split()).replace(missing, "[Errno 2] No such file or directory")


def _files(tree: Path) -> dict[str, str]:
    return {k: v for k, v in verdict.digest(tree).items() if not k.startswith(DERIVED)}


@pytest.mark.parametrize("leaf, as_json", CASES)
def test_a_refusal_names_the_problem_and_changes_nothing(leaf, as_json, box, capsys):
    refusal = REFUSALS[leaf]
    if os.name == "nt" and "readable by group" in refusal.says:
        pytest.skip("Windows files have no group and others modes")
    if refusal.newer:
        config = json.loads((box / ".tine" / "config.json").read_text())
        (box / ".tine" / "config.json").write_text(json.dumps({**config, "version": 9}))
    path = leaf.split()[:1] if leaf.startswith("serve ") else leaf.split()
    words = shlex.split(refusal.argv.format(A="a" * 64))
    before = _files(box)
    argv = [*path, *(["--json"] if as_json and "--" in words else []), *words]
    code, out, err = _tine(capsys, argv + (["--json"] if as_json and "--" not in words else []))
    assert code == refusal.code, out + err
    if as_json:
        document = json.loads(out)
        said = document["error"]
        assert said["exit_code"] == code and err == "", err
        assert refusal.says in _plain(said["message"]), document
    else:
        assert refusal.says in _plain(out + err), out + err
    assert _files(box) == before, verdict.changed(before, _files(box))
