"""Every flag and positional says what it does."""

from __future__ import annotations

import argparse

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
