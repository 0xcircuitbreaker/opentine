"""Argparse wiring and output for ``tine init --auto`` (:mod:`opentine._init_auto`)."""

from __future__ import annotations

import argparse
from typing import Any

from opentine.commands.json_agent import add_json, emit_init_auto, wants_json


def add_init_parser(subparsers: argparse._SubParsersAction) -> None:
    init = subparsers.add_parser("init", help="Initialize a v3 .tine repository")
    init.add_argument("path", nargs="?", default=".",
                      help="Directory to initialize (default: the current one)")  # fmt: skip
    init.add_argument("--bare", action="store_true",
                      help="Create a repository with no working directory")  # fmt: skip
    init.add_argument("--auto", action="store_true",
                      help="Also wire detected agent CLIs, a signing key and capture")  # fmt: skip
    init.add_argument("--push-beside-git", action="store_true",
                      help="With --auto: push runs with git commits (pre-push gate)")  # fmt: skip
    init.add_argument("--dry-run", action="store_true", help="With --auto: show, write nothing")
    add_json(init, "the repository path (tine-cli-init-1)")


def cmd_init_auto(args: argparse.Namespace, console: Any) -> None:
    from opentine._init_auto import run
    from opentine.commands.common import _terminal

    if args.bare:
        raise SystemExit("--auto sets up a working repository; drop --bare")
    result = run(args.path, push_beside_git=args.push_beside_git, dry_run=args.dry_run)
    if wants_json(args):
        emit_init_auto(args.path, result)
    for step in [] if wants_json(args) else result["steps"]:
        name = step.get("agent") or step["step"]
        detail = step.get("detail") or step.get("path") or ""
        console.print(f"  {name:<12} {step['status']:<16} {_terminal(detail)}", markup=False)
    if result["status"] == "fail":
        raise SystemExit(1)


__all__ = ["add_init_parser", "cmd_init_auto"]
