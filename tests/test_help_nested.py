"""``tine help GROUP SUBCOMMAND`` shows what ``tine GROUP SUBCOMMAND --help`` shows."""

from __future__ import annotations

import json

import pytest

import opentine.cli as cli

PATHS = ["repo integrate", "repo storage gc", "share remote add", "export html", "mcp serve",
         "agent who", "plugins export"]  # fmt: skip


@pytest.mark.parametrize("words", PATHS)
def test_help_takes_the_words_of_a_nested_command(capsys, words):
    with pytest.raises(SystemExit):
        cli.main([*words.split(), "--help"])
    wanted = capsys.readouterr().out
    cli.main(["help", *words.split()])
    assert capsys.readouterr().out == wanted


def test_help_json_narrows_to_the_nested_command(capsys):
    cli.main(["help", "repo", "integrate", "--json"])
    assert [c["name"] for c in json.loads(capsys.readouterr().out)["commands"]] == ["integrate"]


@pytest.mark.parametrize("flags", [[], ["--json"]])
def test_an_unknown_nested_word_is_refused(capsys, flags):
    with pytest.raises(SystemExit) as stop:
        cli.main(["help", "repo", "nope", *flags])
    assert stop.value.code != 0 and "repo nope" in "".join(capsys.readouterr())
