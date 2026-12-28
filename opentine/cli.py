"""OpenTine command-line facade: the entry point, which imports the rest when it is used.

``tine --version`` and ``import opentine.cli`` load a handful of modules. The command
modules come in with the first command, through :mod:`opentine._cli_app`; any name
that module exports can be read from this one (PEP 562).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from typing import Any

from opentine._version import __version__


def __getattr__(name: str) -> Any:
    if not name.startswith("__"):
        from opentine import _cli_app

        if name in _cli_app.__all__:
            return getattr(_cli_app, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _here() -> Any:
    """This module, to read a name a caller may have replaced on it (``cli.RUNS_DIR = ...``)."""
    return sys.modules[__name__]


def _with_console(handler: str, namespace: argparse.Namespace) -> None:
    from opentine import _cli_app

    getattr(_cli_app, handler)(namespace, _cli_app.console)


#: Handlers that take the console. Lambdas of this module: the alias tables name them so.
CONSOLE_COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {
    "pricing": lambda namespace: _with_console("cmd_pricing", namespace),
    "serve": lambda namespace: _with_console("cmd_serve", namespace),
}


def main(argv: list[str] | None = None) -> None:
    """Run one ``tine`` invocation; *argv* defaults to the process arguments."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv in (["--version"], ["-V"]):  # before anything a command needs is imported
        raw = argparse.RawDescriptionHelpFormatter  # as the real parser: never wrapped
        version = argparse.ArgumentParser(prog="tine", formatter_class=raw)
        version.add_argument("-V", "--version", action="version", version=f"opentine {__version__}")
        version.parse_args(argv)
    from opentine._format_v4 import write_format
    from opentine.commands import common
    from opentine.commands.globals import apply_global_flags, fips_errors
    from opentine.commands.json_fallback import dispatch, parse_reporting_usage
    from opentine.repository._oplog import operation

    common.RUNS_DIR = _here().RUNS_DIR
    parser, args = parse_reporting_usage(argv, parse)
    apply_global_flags(args)  # --no-compress, --fips (_cli_globals)
    with write_format(getattr(args, "write_format", None)), operation(args.command), fips_errors():
        dispatch(args, lambda: _dispatch(parser, args))


def parse(argv: list[str], parser=None) -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    """Alias expansion and the parse ``main`` does, without running anything."""
    from opentine._user_settings import apply_output_format
    from opentine.commands.canonical_prog import typed
    from opentine.commands.empty_options import refuse_empty
    from opentine.commands.rewrites import expand
    from opentine.commands.unify import expand_alias

    parser = parser or _here()._build_parser()
    typed(parser, argv := expand_alias(parser, list(argv)))  # as typed: 0.99.16 removals
    argv, head, tail = expand(parser, argv)  # group, export and fold spellings
    args = parser.parse_args(head)
    apply_output_format(args, argv)  # as typed: output.format / OPENTINE_OUTPUT default --json
    args.member_command = tail
    args.tine_argv = argv  # `tine run --parallel` re-runs this invocation per member
    refuse_empty(parser, args)  # `--pubkey "$UNSET"` must not mean "no key pinned"
    return parser, args


def resolve(parser, args) -> tuple[Callable | None, argparse.Namespace, bool]:
    """``(handler, args, via_repo)`` the dispatcher would call; the handler is not run.

    *via_repo* handlers take ``(args, console)`` through ``cmd_repo``. A None handler
    means a bare ``tine`` (or, for a non-None command, an unrouted choice).
    """
    from opentine._cli_app import FILE_COMMANDS, REPO_COMMANDS
    from opentine._user_settings import cmd_user_config, is_user_config
    from opentine.commands.git_refs import cmd_tag_v3
    from opentine.commands.unify import tag_is_v3, v3_argv

    # Plain verbs act on the v3 repository when their arguments name things in it.
    if args.command == "tag" and tag_is_v3(args):
        args.name = args.run_id
        args.repo = args.repo or "."
        return cmd_tag_v3, args, True
    if args.command in {"show", "diff", "search", "fork"} and (argv := v3_argv(args)):
        args = parser.parse_args(argv)
    if args.command == "tag" and args.run_id is None:
        parser.error("tag: name a legacy run (with --add/--remove/--list) or run inside a v3 repo")
    if is_user_config(args):  # `tine config set output.format json`: no repository
        return cmd_user_config, args, False
    if args.command == "config" and args.setting_value is not None:
        parser.error(f"unrecognized arguments: {args.setting_value}")
    if owned := getattr(args, "group_handler", None):  # `tine trust policy ...`
        return owned, args, False
    if args.command in FILE_COMMANDS:
        return FILE_COMMANDS[args.command], args, False
    if args.command in REPO_COMMANDS:
        return REPO_COMMANDS[args.command], args, True
    return None, args, False


def _dispatch(parser, args) -> None:
    from opentine._cli_app import BRAND, cmd_repo, console

    handler, args, via_repo = resolve(parser, args)
    if handler is not None and via_repo:
        cmd_repo(args, console, handler)
    elif handler is not None:
        handler(args)
    elif args.command is None:
        console.print(f"\n  [{BRAND}]opentine[/] — git for agent runs\n")
        parser.print_help()
    else:
        # An unrouted parser choice is a packaging bug: fail loudly, not with help.
        print(f"tine: unrouted command {args.command!r}", file=sys.stderr)
        raise SystemExit(1)


__all__ = ["CONSOLE_COMMANDS", "main", "parse", "resolve"]


if __name__ == "__main__":
    main()
