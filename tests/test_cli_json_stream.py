"""``--json`` commands that follow events answer while they run, not when they end."""

from __future__ import annotations

import argparse
import io
import json
import sys

import pytest

from opentine import Repo, cli
from opentine.commands.json_fallback import run_with_json
from opentine.commands.json_stream import streams


@pytest.mark.parametrize(
    ("argv", "live"),
    [
        (["log", "-f", "--json"], True),
        (["log", "--json"], False),
        (["repo", "op", "watch", "--json"], True),
        (["fan-out", "r", "--json"], True),
        (["run", "a.py", "--parallel", "2", "--json"], True),
        (["run", "a.py", "--json"], False),
        (["show", "r", "--json"], False),
    ],
)
def test_only_followers_stream(argv: list[str], live: bool) -> None:
    assert streams(cli.parse(argv)[1]) is live


def _run(monkeypatch, body) -> str:
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    args = argparse.Namespace(command="log", json=True, json_lines=True, follow=True)
    run_with_json(args, lambda: body(out))
    return out.getvalue()


def test_a_line_is_out_before_the_command_ends(monkeypatch) -> None:
    def body(out: io.StringIO) -> None:
        sys.stdout.write('{"row": 1}')
        assert out.getvalue() == ""  # half a line waits for its end
        sys.stdout.write("\n")
        assert out.getvalue() == '{"row": 1}\n'
        sys.stdout.write('{"row": 2}\n')

    assert _run(monkeypatch, body) == '{"row": 1}\n{"row": 2}\n'


def test_a_failure_after_some_lines_ends_with_one_error_object(monkeypatch, capsys) -> None:
    seen = io.StringIO()

    def body(out: io.StringIO) -> None:
        sys.stdout.write('{"row": 1}\nprose\n')
        raise SystemExit(3)

    monkeypatch.setattr(sys, "stdout", seen)
    args = argparse.Namespace(command="log", json=True, json_lines=True, follow=True)
    with pytest.raises(SystemExit):
        run_with_json(args, lambda: body(seen))
    first, last = map(json.loads, seen.getvalue().splitlines())
    assert first == {"row": 1}
    assert last["error"]["exit_code"] == 3
    assert "prose" in capsys.readouterr().err


def test_a_task_error_names_its_exit_code(tmp_path, monkeypatch, capsys) -> None:
    Repo.init(tmp_path)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exited:
        cli.main(["task", "done", "nope", "--holder", "me", "--fencing", "1", "--json"])
    error = json.loads(capsys.readouterr().out)["error"]
    assert error["exit_code"] == exited.value.code == 1
