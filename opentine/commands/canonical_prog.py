"""Usage lines and error prefixes name the canonical spelling of a command.

Group spellings are rewritten to the old verb before argparse runs (see
``groups.rewrite``), so the parser that reports a usage error is the old verb's
parser, and argparse names it by its old ``prog`` (``tine fsck``, ``tine exports
slsa``). ``canonicalise`` renames every such parser, and its subcommands, to the
canonical spelling from the alias table, so ``tine repo storage fsck --help``
prints ``usage: tine repo storage fsck``. Both spellings still parse.
"""

from __future__ import annotations

import argparse

from opentine.commands.aliases import table


def _children(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices
    return {}


def _find(root: argparse.ArgumentParser, path: tuple[str, ...]):
    node = root
    for word in path:
        node = _children(node).get(word)
        if node is None:
            return None
    return node


def _rename(parser: argparse.ArgumentParser, old: str, new: str, seen: set[int]) -> None:
    if id(parser) in seen:
        return
    seen.add(id(parser))
    if parser.prog == old or parser.prog.startswith(f"{old} "):
        parser.prog = new + parser.prog[len(old) :]
    for child in _children(parser).values():
        _rename(child, old, new, seen)


def command_words(path: tuple[str, ...]) -> tuple[str, ...]:
    """*path* without its flags: ``fork --onto`` is spelled ``tine fork``."""
    return tuple(word for word in path if not word.startswith("-"))


def canonicalise(root: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Give every aliased parser the canonical spelling as its ``prog``."""
    for row in sorted(table(), key=lambda row: len(row.old)):
        node = _find(root, row.old)
        if node is None:
            continue
        new = " ".join((root.prog, *command_words(row.new)))
        _rename(node, node.prog, new, set())
    return root


def name_choice(root: argparse.ArgumentParser, argv: list[str]) -> None:
    """Name a positional-choice alias's parser by the spelling typed in *argv*.

    ``plugin export`` and ``plugins export`` reach the ``plugin`` parser, whose
    ``export`` is a positional choice, not a subparser, so ``canonicalise`` cannot
    rename it. When either is typed, usage says ``tine plugins``, the spelling the
    deprecation notice names; ``tine repo integrate plugin`` keeps its own path.
    """
    words = tuple(word for word in argv if not word.startswith("-"))
    for row in table():
        new = command_words(row.new)
        if _find(root, row.old) is not None or len(row.old) < 2 or new[-1:] != row.old[-1:]:
            continue
        parent = _find(root, row.old[:-1])
        typed = words[: len(row.old)] in (row.old, new)
        if parent is not None and typed and _is_choice(parent, row.old[-1]):
            parent.prog = " ".join((root.prog, *new[:-1]))


def _is_choice(parser: argparse.ArgumentParser, word: str) -> bool:
    return any(
        not a.option_strings and a.choices and not isinstance(a.choices, dict) and word in a.choices
        for a in parser._actions
    )


__all__ = ["canonicalise", "command_words", "name_choice"]
