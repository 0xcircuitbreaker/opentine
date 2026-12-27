"""The typable command surface: what ``tine help --json`` and docs/CLI-REFERENCE.md list.

A group word (``tine trust witness``) is a listing-only stub whose argv is
rewritten to an old verb's parser (``witness``) before parsing; that parser is
an internal target once its own spelling is removed (0.99.16). ``target``
resolves a stub to the parser it reaches, so the canonical spelling is
documented with the real flags, and ``typable`` drops removed spellings.
"""

from __future__ import annotations

import argparse
import copy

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


def _listing(parser: argparse.ArgumentParser, hidden: frozenset[str]) -> None:
    """An invalid choice under *parser* lists its choices without *hidden*."""
    check = parser._check_value

    def _check_value(action, value):
        if (
            action.choices is None
            or value in action.choices
            or not isinstance(action, argparse._SubParsersAction)
        ):
            return check(action, value)
        view = copy.copy(action)  # same name and metavar, the typable choices only
        view.choices = [name for name in action.choices if name not in hidden]
        view.metavar = getattr(action, "tine_metavar", action.metavar)  # errors name the dest
        return check(view, value)

    parser._check_value = _check_value  # type: ignore[method-assign]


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
        sub.tine_metavar = sub.metavar  # type: ignore[attr-defined]
        if sub.metavar is None:
            sub.metavar = "{" + ",".join(n for n in sub.choices if n not in hidden) + "}"
        sub._choices_actions = [a for a in sub._choices_actions if a.dest not in hidden]
        _listing(root, hidden)
    return root


__all__ = ["find", "hide_removed", "subparsers", "target", "typable"]
