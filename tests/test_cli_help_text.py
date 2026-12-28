"""Every flag and positional says what it does."""

from __future__ import annotations

import argparse

from opentine.commands.flag_help import describe_flags
from opentine.commands.flag_names import command, walk
from opentine.commands.parser import _build_parser


def _undescribed(parser: argparse.ArgumentParser) -> list[str]:
    bad = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) or action.help is argparse.SUPPRESS:
            continue
        name = "/".join(action.option_strings) or action.dest
        text = (action.help or "").strip()
        echo = text.lower().strip(".") in {action.dest.replace("_", " "), name.strip("-")}
        if len(text) < 5 or echo:
            bad.append(f"{command(parser)} {name}: {text!r}")
    return bad


def test_every_flag_and_positional_has_help():
    missing = sorted(line for parser in walk(_build_parser()) for line in _undescribed(parser))
    assert not missing, "describe these (read the handler first):\n" + "\n".join(missing)


def test_a_flag_that_only_shares_a_common_name_gets_no_common_text():
    parser = argparse.ArgumentParser(prog="tine x")
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tenant", nargs="+")
    parser.add_argument("--token-file")
    describe_flags(parser)
    assert [line.split(":")[0] for line in _undescribed(parser)] == ["x --json", "x --repo",
                                                                     "x --tenant"]  # fmt: skip


def test_help_names_what_the_command_takes_and_prints():
    """``log`` lists events (runs with ``--oneline``); ``clone`` takes a URL only."""
    held = {command(p): {a.dest: a.help for a in p._actions} for p in walk(_build_parser())}
    assert "events" in held["repo log"]["ref"] and "events" in held["repo log"]["limit"]
    assert "events" in held["log"]["ref"] and "events" in held["log"]["limit"]
    assert held["clone"]["remote"] == "The remote's URL"
    assert "name" in held["fetch"]["remote"]


def test_every_help_text_renders():
    """A stray ``%`` in a help string only fails when somebody asks for help."""
    for parser in walk(_build_parser()):
        parser.format_help()


def test_the_check_sees_a_missing_or_empty_help():
    parser = argparse.ArgumentParser(prog="tine x")
    parser.add_argument("--no-text")
    parser.add_argument("--echo", help="echo")
    parser.add_argument("--hidden", help=argparse.SUPPRESS)
    assert [line.split(":")[0] for line in _undescribed(parser)] == ["x --no-text", "x --echo"]
