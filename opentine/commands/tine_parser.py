"""The ``tine`` argument parser: hidden flag spellings and helpful choice errors.

Subparsers are built with their parent's class, so every ``tine`` command is one
of these. It changes two things about ``argparse``:

* an abbreviation that matches two spellings of the *same* flag (``--ou`` for
  ``--output`` and the hidden ``--out``) is not ambiguous;
* an invalid choice lists canonical names only (no alias, no removed spelling)
  and names the nearest one: ``did you mean `tine trust witness`?``.
"""

from __future__ import annotations

import argparse
import difflib
from typing import Any, NoReturn


class TineParser(argparse.ArgumentParser):
    def _get_option_tuples(self, option_string: str) -> list[Any]:
        found = super()._get_option_tuples(option_string)  # type: ignore[misc]
        if len({id(match[0]) for match in found}) == 1:
            return found[:1]
        return found

    def _check_value(self, action: argparse.Action, value: Any) -> None:
        if action.choices is None or value in action.choices:
            return
        if isinstance(action, argparse._SubParsersAction):
            _bad_command(self, action, str(value))
        names = [str(choice) for choice in action.choices]
        near = _nearest(str(value), names)
        _refuse(action, value, names, repr(near) if near else None)


def _nearest(value: str, names: list[str]) -> str | None:
    folded = {name.lower(): name for name in reversed(names)}
    hits = difflib.get_close_matches(value.lower(), list(folded), n=1, cutoff=0.6)
    return folded[hits[0]] if hits else None


def _refuse(action: argparse.Action, value: Any, names: list[str], near: str | None) -> NoReturn:
    hint = f"did you mean {near}? " if near else ""
    listed = ", ".join(map(repr, names))
    raise argparse.ArgumentError(action, f"invalid choice: {value!r} ({hint}choose from {listed})")


def _bad_command(parser: argparse.ArgumentParser, action: Any, value: str) -> NoReturn:
    """Refuse a subcommand; an alias near *value* is suggested by its canonical name."""
    from opentine.commands.aliases import with_removed

    path = tuple(parser.prog.split()[1:])
    aliases = {row.old: row.new for row in with_removed()}
    removed = getattr(parser, "removed_names", frozenset())
    names = [n for n in action.choices if n not in removed and (*path, n) not in aliases]
    near = _nearest(value, list(action.choices))
    spelled = None
    if near is not None:
        words = aliases.get((*path, near), (*path, near))
        spelled = f"`tine {' '.join(words)}`"
    _refuse(action, value, names or [n for n in action.choices if n not in removed], spelled)


__all__ = ["TineParser"]
