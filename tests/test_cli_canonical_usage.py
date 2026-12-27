"""Usage lines and error prefixes name the canonical spelling, never a removed one.

A group spelling is rewritten to the old verb before argparse runs, so without
``canonical_prog`` ``tine repo storage fsck --help`` printed ``usage: tine fsck``
and ``tine fork RUN --onto M`` failed as ``tine rebase: ...``.
"""

from __future__ import annotations

import re

import pytest

from opentine import cli
from opentine.commands.aliases import with_removed
from opentine.commands.canonical_prog import command_words
from opentine.commands.removed import REMOVED

# Every canonical path, the replacements of the 0.99.16 removals included.
CANONICAL = sorted({row.new for row in with_removed()})
_OLD = sorted((" ".join(old) for old in REMOVED), key=len, reverse=True)
DEPRECATED = re.compile(r"(?<![\w./-])tine (" + "|".join(map(re.escape, _OLD)) + r")(?![\w-])")

# One parser behind two canonical paths: ``plugins export`` is rewritten to the
# ``plugin`` verb, whose ``export`` is a positional choice, not a subparser, so its
# usage reads ``tine plugins ... {export} DIR``. ``tine repo integrate plugin`` keeps
# its own path.
SHARED = {("plugins", "export"): "plugins"}


def _usage(argv: list[str], capsys) -> str:
    with pytest.raises(SystemExit):
        cli.parse(argv)
    out = capsys.readouterr()
    return (out.out + out.err).split("\n\n")[0]


@pytest.mark.parametrize("path", CANONICAL, ids=" ".join)
def test_help_on_a_canonical_path_prints_that_path(path, capsys, monkeypatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_NO_DEPRECATION", "1")
    usage = _usage([*path, "--help"], capsys)
    words = SHARED.get(path) or " ".join(command_words(path))
    assert usage.startswith(f"usage: tine {words} ") or usage == f"usage: tine {words}", usage
    assert not DEPRECATED.search(usage), usage


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["repo", "storage", "fsck", "--bogus-flag-x"], None),
        (["export", "slsa"], "tine export slsa"),
        (["export", "html"], "tine export html"),
        (["fork", "RUN", "--onto"], "tine fork"),
        (["eval", "score"], "tine eval score"),
    ],
)
def test_usage_errors_name_the_canonical_path(argv, expected, capsys, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("OPENTINE_NO_DEPRECATION", "1")
    with pytest.raises(SystemExit) as exit_info:
        cli.parse(argv)
    assert exit_info.value.code == 2
    err = capsys.readouterr().err
    if expected:
        assert f"usage: {expected} " in err and f"\n{expected}: error:" in err, err
    assert not DEPRECATED.search(err), err


def test_fork_onto_errors_say_tine_fork(capsys, monkeypatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)  # no repository here: the handler refuses
    monkeypatch.setenv("OPENTINE_NO_DEPRECATION", "1")
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["fork", "some-run", "--onto", "some-model"])
    assert exit_info.value.code != 0
    err = capsys.readouterr().err
    assert err.startswith("tine fork: "), err
    assert "rebase" not in err, err


def test_the_removed_spelling_is_refused_and_fork_onto_reaches_the_handler(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as refused:
        cli.parse(["rebase", "r", "--onto-model", "m"])
    assert refused.value.code == 2 and "use `tine fork --onto`" in capsys.readouterr().err
    _, new = cli.parse(["fork", "r", "--onto", "m"])
    assert (new.command, new.onto_model) == ("rebase", "m")


def test_fork_onto_usage_names_the_onto_flag(capsys, monkeypatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)
    usage = _usage(["fork", "RUN", "--onto", "MODEL", "--help"], capsys)
    assert "--onto MODEL" in usage and "--onto-model" not in usage, usage
