"""The typable command surface: what ``tine help --json`` and docs/CLI-REFERENCE.md list.

A group word (``tine trust witness``) is a listing-only stub whose argv is
rewritten to an old verb's parser (``witness``) before parsing; that parser is
an internal target once its own spelling is removed (0.99.16). ``target``
resolves a stub to the parser it reaches, so the canonical spelling is
documented with the real flags, and ``typable`` drops removed spellings.
"""

from __future__ import annotations

import argparse

from opentine.commands.registry import EXPORT_WORDS, GROUPS
from opentine.commands.removed import is_removed_path


def subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction | None:
    return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)


def find(root: argparse.ArgumentParser, path: tuple[str, ...]):
    """The parser at *path* (choice names from *root*), or None."""
    node = root
    for word in path:
        sub = subparsers(node)
        node = None if sub is None else sub.choices.get(word)
        if node is None:
            return None
    return node


def target(root, path: tuple[str, ...], parser: argparse.ArgumentParser):
    """The parser a group word's argv rewrite reaches; *parser* itself otherwise."""
    words = GROUPS.get(path[0], ("", {}))[1] if path else {}
    old = words.get(path[1:])
    if old is None and path[:1] == ("export",):
        old = EXPORT_WORDS.get(path[1:])
    found = find(root, old) if old and old != path else None
    return found if found is not None else parser


def typable(path: tuple[str, ...], names) -> list[str]:
    """The choice *names* under *path* that are not removed spellings, sorted."""
    return [name for name in sorted(names) if not is_removed_path((*path, name))]


__all__ = ["find", "subparsers", "target", "typable"]
