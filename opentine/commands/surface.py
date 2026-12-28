"""The typable command surface: what ``tine help --json`` and docs/CLI-REFERENCE.md list.

A group word (``tine trust witness``) is a listing-only stub whose argv is
rewritten to an old verb's parser (``witness``) before parsing; that parser is
an internal target once its own spelling is removed (0.99.16). ``target``
resolves a stub to the parser it reaches, so the canonical spelling is
documented with the real flags, and ``typable`` drops removed spellings.
"""

from __future__ import annotations

import argparse

from opentine.commands.registry import EXPORT_KINDS, GROUPS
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
    if len(path) == 2 and path[0] == "export" and path[1] in EXPORT_KINDS:
        old = EXPORT_KINDS[path[1]][0]
    found = find(root, old) if old and old != path else None
    if found is None and old and len(old) > 1:  # `plugin export`: a choice, not a parser
        verb = find(root, old[:-1])
        found = verb if verb is not None and subparsers(verb) is None else None
    return found if found is not None else parser


def kinds(root, path: tuple[str, ...]) -> list[tuple[str, argparse.ArgumentParser, str]]:
    """``(word, parser, summary)`` of every ``tine export KIND``; empty for other paths."""
    if path != ("export",):
        return []
    return [(word, find(root, old), summary) for word, (old, summary) in EXPORT_KINDS.items()]


def typable(path: tuple[str, ...], names) -> list[str]:
    """The choice *names* under *path* that are not removed spellings, sorted."""
    return [name for name in sorted(names) if not is_removed_path((*path, name))]


def hide_removed(root: argparse.ArgumentParser, path: tuple[str, ...] = ()):
    """Drop removed spellings from every usage listing under *root* (0.99.16).

    They still parse (an internal rewrite target is one): only the ``{a,b}``
    metavar, the help rows and the invalid-choice error leave them out.
    """
    sub = subparsers(root)
    if sub is None:
        return root
    hidden = frozenset(name for name in sub.choices if is_removed_path((*path, name)))
    for name, child in sub.choices.items():
        if name not in hidden:  # an internal target keeps its own listing
            hide_removed(child, (*path, name))
    if hidden:
        if sub.metavar is None:
            sub.metavar = "{" + ",".join(n for n in sub.choices if n not in hidden) + "}"
        sub._choices_actions = [a for a in sub._choices_actions if a.dest not in hidden]
        root.removed_names = hidden  # type: ignore[attr-defined]  # read by TineParser
    return root


__all__ = ["find", "hide_removed", "kinds", "subparsers", "target", "typable"]
