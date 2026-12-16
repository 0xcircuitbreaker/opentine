"""Noun groups: ``tine repo storage gc ...`` is ``tine gc ...`` by argv rewrite.

The groups and their word -> verb maps live in ``_cli_registry.GROUPS``. Routing
generalises the plain-verb -> ``repo-*`` rewrite in ``_cli_unify``: the group words
are replaced by the old verb's argv prefix *before* parsing, so the new spelling
is parsed by the very parser of the old one and reaches the same handler with the
same Namespace. Everything after the matched words (flags, positionals, a ``--``
passthrough tail) is kept verbatim; ``cli.parse`` still records the argv the user
typed as ``args.tine_argv``.

The group itself is a real subparser (with one child per word) only so that
``tine repo``, ``tine repo --help`` and ``tine help repo`` list the subcommands;
a bare or unknown group word falls through to it and prints that listing.
"""

from __future__ import annotations

import argparse
import os
import sys

from opentine.commands.registry import (
    DEPRECATED,
    EXPORT_WORDS,
    EXTENDED,
    FLAG_VERBS,
    GROUPS,
    HIDDEN,
    NODES,
    SWITCHES,
)


def rewrite(argv: list[str]) -> list[str]:
    """The old-verb argv a group spelling stands for; any other argv is unchanged."""
    if bundle := _bundle_target(argv):
        return ["bundle", "verify", bundle]
    if moved := _flag_verb(argv):
        return moved
    if len(argv) > 1 and argv[0] == "export" and (old := EXPORT_WORDS.get((argv[1],))):
        if not _names_a_run(argv[1]):  # `tine export html` on a run named html
            return [*old, *argv[2:]]
    if not argv or argv[0] not in GROUPS:
        return argv
    group, words = argv[0], GROUPS[argv[0]][1]
    for size in sorted({len(key) for key in words}, reverse=True):
        key = tuple(argv[1 : 1 + size])
        if key in words:
            rest = argv[1 + size :]
            return [*_switch((group, *key), rest, words[key]), *_drop((group, *key), rest)]
    return argv


# Global flags that may precede the verb (``tine --fips fork ...``): kept as is.
_GLOBALS: frozenset[str] = frozenset({"--no-compress", "--fips", "--for-legacy"})


def _lead(argv: list[str]) -> int:
    """How many leading argv words are global flags (``--format N`` counts two)."""
    at = 0
    while at < len(argv):
        if argv[at] in _GLOBALS or argv[at].startswith("--format="):
            at += 1
        elif argv[at] == "--format" and at + 1 < len(argv):
            at += 2
        else:
            break
    return at


def _flag_verb(argv: list[str]) -> list[str] | None:
    """``tine fork RUN --onto M ...`` is ``tine rebase RUN --onto-model M ...``."""
    if (lead := _lead(argv)) and (moved := _flag_verb(argv[lead:])):
        return [*argv[:lead], *moved]
    if not argv or argv[0] not in FLAG_VERBS:
        return None
    flag, target, old = FLAG_VERBS[argv[0]]
    head = _head(argv[1:])
    if not any(a == flag or a.startswith(f"{flag}=") for a in head):
        return None
    renamed = [old + a[len(flag) :] if a == flag or a.startswith(f"{flag}=") else a for a in head]
    return [*target, *renamed, *argv[1 + len(head) :]]


def _bundle_target(argv: list[str]) -> str | None:
    """``tine verify FILE`` on a ``tine bundle`` file is ``tine bundle verify FILE``.

    Only the bare two-word form is routed: run-verify flags mean a run.
    """
    if len(argv) != 2 or argv[0] != "verify" or argv[1].startswith("-"):
        return None
    from opentine._bundle import MAGIC

    try:
        with open(argv[1], "rb") as handle:
            return argv[1] if handle.read(len(MAGIC)) == MAGIC else None
    except OSError:
        return None


def _names_a_run(word: str) -> bool:
    """Whether the old ``tine export WORD`` found a run (file, or id under .tine_runs)."""
    from opentine.commands.common import _find_run

    return os.path.exists(word) or _find_run(word) is not None


def _head(rest: list[str]) -> list[str]:
    return rest[: rest.index("--")] if "--" in rest else rest


def _switch(path: tuple[str, ...], rest: list[str], prefix: tuple[str, ...]) -> tuple[str, ...]:
    for flag, target in SWITCHES.get(path, {}).items():
        if flag in _head(rest):
            return target
    return prefix


def _drop(path: tuple[str, ...], rest: list[str]) -> list[str]:
    flags = SWITCHES.get(path, {})
    head = _head(rest)
    return [a for a in head if a not in flags] + rest[len(head) :]


def notice(argv: list[str], parser=None) -> None:
    """The opt-in stderr notice for a deprecated spelling (``aliases.table``).

    A row is matched by its whole argv prefix, so ``tine plugin export`` warns
    and permanent argv never does; a bare verb listed in ``DEPRECATED`` but not
    in the table (a test hook) warns on its first word.
    """
    from opentine.commands.aliases import deprecated_row, table
    from opentine.commands.canonical_prog import name_choice

    if parser is not None:  # usage then names the spelling this notice names
        name_choice(parser, argv)
    if not argv or os.environ.get("OPENTINE_NO_DEPRECATION"):
        return
    if row := deprecated_row(argv):
        old, new = " ".join(row.old), " ".join(row.new)
        print(f"tine: `tine {old}` is now `tine {new}`; the old spelling still works",
              file=sys.stderr)  # fmt: skip
    elif argv[0] in DEPRECATED and all(r.old[0] != argv[0] for r in table() if r.deprecated):
        print(
            f"tine: `tine {argv[0]}` is now `{DEPRECATED[argv[0]]}`; the old spelling still works",
            file=sys.stderr,
        )


def add_group_parsers(sub: argparse._SubParsersAction, summaries: dict[str, str]) -> None:
    """One listing-only subparser per group, children summarised from their verbs."""
    for group, (summary, words) in GROUPS.items():
        nodes: dict[tuple[str, ...], argparse._SubParsersAction] = {}
        if group in EXTENDED:  # list the words under the verb's own subcommands
            parser = sub.choices[group]
            nodes[()] = next(
                a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
            )
        else:
            parser = sub.add_parser(group, help=summary, description=summary)
            nodes[()] = parser.add_subparsers(dest=f"{group}_command", metavar="SUBCOMMAND")
        for key, prefix in words.items():
            for depth in range(1, len(key)):
                if key[:depth] not in nodes:
                    text = NODES.get((group, *key[:depth]), "")
                    child = nodes[key[: depth - 1]].add_parser(
                        key[depth - 1], help=text, description=text
                    )
                    nodes[key[:depth]] = child.add_subparsers(metavar="SUBCOMMAND")
            text = NODES.get((group, *key)) or summaries.get(prefix[0], "")
            nodes[key[:-1]].add_parser(key[-1], help=text, add_help=False)
            if (group, *key) in HIDDEN:  # parses, but only `tine help --all` lists it
                nodes[key[:-1]]._choices_actions.pop()
        if adder := OWNED.get(group):  # a real subcommand, not a rewrite
            adder(nodes[()])


def _add_trust_policy(group_sub: argparse._SubParsersAction) -> None:
    from opentine.commands.trust_bundle import add_bundle_parser
    from opentine.commands.trust_policy import add_policy_parser
    from opentine.commands.trust_root import add_root_parser

    add_policy_parser(group_sub)
    add_root_parser(group_sub)
    add_bundle_parser(group_sub)


# Group words with their own parser and handler (``group_handler`` on the
# Namespace, honoured by ``cli.resolve``) instead of an argv rewrite.
OWNED = {"trust": _add_trust_policy}


def cmd_group(args: argparse.Namespace) -> None:
    """A bare (or incomplete) group spelling: list what it contains."""
    from opentine.commands.parser import _build_parser

    parser = _build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    target = sub.choices[args.command]
    word = getattr(args, f"{args.command}_command", None)
    if word:
        inner = next(a for a in target._actions if isinstance(a, argparse._SubParsersAction))
        target = inner.choices[word]
    target.print_help()


COMMANDS = {group: cmd_group for group in GROUPS if group not in EXTENDED}

__all__ = ["COMMANDS", "add_group_parsers", "cmd_group", "notice", "rewrite"]
