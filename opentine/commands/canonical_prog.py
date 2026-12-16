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


__all__ = ["canonicalise", "command_words"]
