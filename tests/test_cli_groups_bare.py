"""A group word typed alone lists what it holds, or says that it needs a command."""

from __future__ import annotations

import pytest

from opentine import cli
from opentine.commands.surface import subparsers
from tests._cli_paths import leaves
from tests.cli_refusals import BARE

HELP = sorted(name[5:] for name, parser in leaves().items() if subparsers(parser))
#: Without a command these do something of their own.
ACTS = {"ingest", "remote"}


@pytest.mark.parametrize("group", [g for g in HELP if g not in BARE | ACTS])
def test_a_bare_group_lists_its_commands(group, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    try:
        cli.main(group.split())
    except SystemExit as exc:
        assert not exc.code
    out = capsys.readouterr().out
    assert f"tine {group}" in out and "positional arguments" in out
    assert list(tmp_path.iterdir()) == []


def test_the_groups_named_here_exist():
    assert ACTS | (BARE - {"plugins", "serve"}) <= set(HELP)
