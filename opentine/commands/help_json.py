"""``tine help --json``: the command and flag tree as ``tine-help/1`` (0.45).

The web generates its CLI reference from this instead of scraping ``--help``.
It walks the same parser ``tine`` dispatches with, so a verb, a flag or a
choice cannot be documented that does not parse. Commands are sorted by name
and flags kept in declaration order, so the output is stable to diff.
A default that is an absolute path or an environment variable's value is
published as ``null``: it is machine-specific and may be a secret. Group
spellings (``tine share push``) are listed under their group with the verb
they stand for in ``summary``; the registry is :mod:`opentine.commands.registry`.
Each top-level command names its one ``canonical`` spelling and its ``aliases``,
and the document's ``aliases`` list is the whole table with ``since``,
``deprecated`` (always false since 0.99.16) and ``permanent``
(:mod:`opentine.commands.aliases`). Spellings removed in 0.99.16 are not
commands: a group word is documented with the flags of the parser it reaches,
and ``removed`` lists each removed spelling with its replacement.
"""

from __future__ import annotations

import argparse
import os
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from opentine._version import __version__
from opentine.commands.aliases import help_rows, spellings
from opentine.commands.registry import VISIBLE_COMMANDS
from opentine.commands.removed import REMOVED, REMOVED_IN
from opentine.commands.surface import kinds, target, typable

SCHEMA = "tine-help/1"
_SKIP = (argparse._HelpAction, argparse._SubParsersAction)


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, list | tuple):
        return [v if v is None or isinstance(v, bool | int | float | str) else str(v)
                for v in value]  # fmt: skip
    return str(value)


def _portable_default(value: Any) -> Any:
    """*value*, unless it is machine-specific: an absolute path (the install
    directory, ``$HOME``) or an environment variable's value, which may be a
    secret. The tree is published, so neither may leak into it."""
    if not isinstance(value, str) or not value:
        return value
    if PurePosixPath(value).is_absolute() or PureWindowsPath(value).is_absolute():
        return None
    if len(value) >= 8 and value in os.environ.values():
        return None
    return value


def _flag(action: argparse.Action) -> dict[str, Any]:
    default = action.default
    if default is argparse.SUPPRESS:
        default = None
    help_text = None if action.help is argparse.SUPPRESS else action.help
    return {
        "flags": list(action.option_strings) or [action.dest],
        "dest": action.dest,
        "help": help_text,
        "metavar": _plain(action.metavar),
        "nargs": _plain(action.nargs),
        "choices": None if action.choices is None else [_plain(c) for c in action.choices],
        "required": bool(action.required)
        if action.option_strings
        else action.nargs not in ("?", "*", argparse.REMAINDER),
        "takes_value": action.nargs != 0,
        "default": _portable_default(_plain(default)),
    }


def _sub(parser: argparse.ArgumentParser) -> argparse._SubParsersAction | None:
    return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)


def _node(root, path: tuple[str, ...], parser: argparse.ArgumentParser, summary: str) -> dict:
    name, top = path[-1], len(path) == 1
    parser = target(root, path, parser)
    sub = _sub(parser)
    children = []
    if sub is not None:
        helps = {a.dest: a.help or "" for a in sub._choices_actions}
        for child in typable(path, sub.choices):
            p = sub.choices[child]
            children.append(_node(root, (*path, child), p, helps.get(child, p.description or "")))
    for word, p, text in kinds(root, path):
        children.append(_node(root, (*path, word), p, text))
    node: dict[str, Any] = {
        "name": name,
        "summary": summary or "",
        "usage": " ".join(parser.format_usage().split()).removeprefix("usage: "),
        "flags": [_flag(a) for a in parser._actions if not isinstance(a, _SKIP)],
        "subcommands": children,
    }
    if top:
        node["advanced"] = name not in VISIBLE_COMMANDS
        node["canonical"], node["aliases"] = spellings(name)
    return node


def help_tree(parser: argparse.ArgumentParser) -> dict[str, Any]:
    """The ``tine-help/1`` document for the built ``tine`` *parser*."""
    sub = _sub(parser)
    summaries: dict[str, str] = getattr(parser, "tine_summaries", {})
    commands = [] if sub is None else [
        _node(parser, (name,), sub.choices[name], summaries.get(name, ""))
        for name in typable((), sub.choices)
    ]  # fmt: skip
    return {
        "command": "help",
        "schema": SCHEMA,
        "version": __version__,
        "prog": "tine",
        "global_flags": [_flag(a) for a in parser._actions if not isinstance(a, _SKIP)],
        "commands": commands,
        "aliases": help_rows(),
        "removed": [
            {"spelling": " ".join(old), "replacement": " ".join(new), "removed_in": REMOVED_IN}
            for old, new in sorted(REMOVED.items())
        ],
    }


__all__ = ["SCHEMA", "help_tree"]
