"""``tine --help`` lists the porcelain, then the groups; ``tine help --all`` the rest.

Advanced verbs are hidden from the listing only: they stay in the subparsers'
``choices``, so they parse, dispatch and print their own ``--help`` unchanged.
The low-level ``repo-*`` verbs are hidden members of ``tine repo``
(``registry.PLUMBING``), listed only by ``tine help --all``.
"""

from __future__ import annotations

import argparse
import sys

from opentine._user_settings import add_text_flags
from opentine.commands.canonical_prog import canonicalise
from opentine.commands.export_words import describe
from opentine.commands.flag_help import describe_flags
from opentine.commands.flag_names import canonicalise_flags
from opentine.commands.groups import add_group_parsers
from opentine.commands.json_fallback import add_json_fallback
from opentine.commands.registry import (
    HELP_GROUPS,
    OTHER_TOP,
    PLUMBING,
    PORCELAIN,
    advanced,
)
from opentine.commands.schema import COMMANDS as SCHEMA_COMMANDS
from opentine.commands.schema import add_schema_parser
from opentine.commands.surface import hide_removed, kinds, subparsers, target, typable

_HINT = "Run `tine help --all` for every command, `tine help COMMAND` for one."


def _subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))


def _rows(names, summaries: dict[str, str]) -> list[str]:
    return [f"    {name:<14}{summaries.get(name, '')}".rstrip() for name in names]


def _everyday(summaries: dict[str, str]) -> list[str]:
    """Porcelain first, then the groups, then the other top-level commands."""
    return [
        "  Porcelain:", *_rows(PORCELAIN, summaries),
        "  Groups (`tine GROUP --help` lists one):", *_rows(HELP_GROUPS, summaries),
        "  Also top-level:", *_rows(OTHER_TOP, summaries),
    ]  # fmt: skip


def _plumbing(summaries: dict[str, str]) -> list[str]:
    """The hidden ``tine repo`` members, with the low-level verb each one is."""
    return [f"    repo {v:<9}{summaries.get(f'repo-{v}', '')}".rstrip() for v in PLUMBING]


def finish_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Add ``help`` and hide advanced verbs from ``tine --help``."""
    sub = _subparsers(parser)
    add_schema_parser(sub)  # 0.45: the published JSON Schemas
    helper = sub.add_parser("help", help="Show help for tine or one command")
    helper.add_argument("topic", nargs="?", metavar="COMMAND", help="The command to show help for")
    helper.add_argument("words", nargs="*", metavar="WORD", help="Its subcommand, if it is a group")
    helper.add_argument("--all", action="store_true", help="List every command by section")
    helper.add_argument(
        "--json", action="store_true", help="Print the command and flag tree as tine-help/1"
    )
    summaries = {action.dest: action.help or "" for action in sub._choices_actions}
    add_group_parsers(sub, summaries)
    summaries = {action.dest: action.help or "" for action in sub._choices_actions}
    parser.tine_summaries = summaries  # type: ignore[attr-defined]
    # Only the help listing reads _choices_actions; parsing reads sub.choices.
    sub._choices_actions = []
    sub.metavar = "COMMAND"
    sub.help = _HINT
    parser.formatter_class = argparse.RawDescriptionHelpFormatter
    parser.epilog = "\n".join(["everyday commands:", *_everyday(summaries)])
    add_json_fallback(parser)  # `--json` on every leaf (0.36, A3)
    add_text_flags(parser)  # `--text` beside every `--json` (0.17 output.format)
    canonicalise(parser)  # usage names `tine repo storage fsck`, not `tine fsck`
    describe(sub.choices["export"])  # `tine export slsa ...` and the other kinds
    describe_flags(parser)  # `--repo`, `--json` and the remote flags
    canonicalise_flags(parser)  # one name each for key files and output paths
    return hide_removed(parser)  # usage lists no removed spelling (`tine feed --help`)


def _nested(parser: argparse.ArgumentParser, path: tuple[str, ...]):
    """The parser ``tine WORD WORD...`` reaches, or None."""
    node = parser
    for depth, word in enumerate(path):
        above, sub = path[:depth], subparsers(node)
        found = {name: kind for name, kind, _ in kinds(parser, above)}
        found |= {name: sub.choices[name] for name in typable(above, sub.choices)} if sub else {}
        if word not in found:
            return None
        node = target(parser, path[: depth + 1], found[word])
    return node


def cmd_help(args: argparse.Namespace) -> None:
    from opentine.commands.parser import _build_parser

    parser = _build_parser()
    sub = _subparsers(parser)
    summaries = parser.tine_summaries  # type: ignore[attr-defined]
    path = (args.topic, *getattr(args, "words", ())) if args.topic else ()
    if getattr(args, "json", False):
        from opentine.commands.help_json import help_tree
        from opentine.commands.json import emit

        tree = help_tree(parser)
        if args.topic:
            tree["commands"] = [c for c in tree["commands"] if c["name"] == args.topic]
            for word in path[1:]:
                below = [c for found in tree["commands"] for c in found["subcommands"]]
                tree["commands"] = [c for c in below if c["name"] == word]
            if not tree["commands"]:
                from opentine.commands.errors import NOT_FOUND, fail, set_json_mode

                set_json_mode(True)  # `help` takes --json itself, not via the fallback
                fail(f"tine help: no such command {' '.join(path)!r}", NOT_FOUND)
        emit(tree)
    elif args.topic:
        from opentine.commands.removed import reject

        reject(list(path))  # `tine help witness`: removed in 0.99.16, names the new one
        found = _nested(parser, path) if path[1:] else sub.choices.get(args.topic)
        if found is None:
            print(f"tine help: no such command {' '.join(path)!r}", file=sys.stderr)
            raise SystemExit(2)
        found.print_help()
    elif args.all:
        lines = ["Everyday:", *_everyday(summaries), "", "Plumbing (hidden `tine repo` members):"]
        lines += [*_plumbing(summaries), "", "Advanced:"]
        print("\n".join(lines + _rows(advanced(sub.choices), summaries)))
    else:
        parser.print_help()


COMMANDS = {"help": cmd_help, **SCHEMA_COMMANDS}

__all__ = ["COMMANDS", "cmd_help", "finish_parser"]
