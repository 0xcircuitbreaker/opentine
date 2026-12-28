"""``tine import --fleet``: flag checks and output (see :mod:`opentine._import_fleet`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from opentine.commands.common import BRAND, _terminal, console
from opentine.commands.errors import fail
from opentine.commands.import_place import print_refs

FLEET_HELP = "Claude Code: one child run per subagent, forked at its spawning step (needs --repo)"


def add_extra_args(parser: argparse.ArgumentParser) -> None:
    from opentine.commands.git_ai import add_sign_key
    from opentine.commands.import_entire_all import ALL_HELP

    parser.add_argument("--fleet", action="store_true", help=FLEET_HELP)
    parser.add_argument("--all", action="store_true", help=ALL_HELP)
    parser.add_argument(
        "--adapter",
        metavar="NAME",
        help="Read SOURCE with this adapter (a built-in, or an allowlisted entry point)",
    )
    add_sign_key(parser)


def check_fleet(args: argparse.Namespace) -> None:
    if getattr(args, "sign_key", None) and args.format != "git-ai":
        fail("--key-file signs imported Git AI notes: use it with --format git-ai.")
    if not getattr(args, "fleet", False):
        return
    if not args.repo or args.save:
        fail("--fleet records into a repository: pass --repo PATH and no --save.")


def import_fleet(args, repo, events, target, capture, source_format: str) -> None:
    from opentine._hook_journal import agent_types
    from opentine._import_fleet import fleet_cost, record_fleet

    if source_format != "claude-code-transcript":
        raise ValueError(f"--fleet imports Claude Code sessions, not {source_format}")
    manifest = record_fleet(
        repo, events, target, capture, source_format, journal=agent_types(repo.path)
    )
    cost = fleet_cost(repo, manifest)
    if getattr(args, "json", False):
        out: dict[str, Any] = {"command": "import", "fleet": manifest, "cost_usd": str(cost),
                               "ref": target.ref, "refs": target.refs}  # fmt: skip
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
        return
    console.print(
        f"[{BRAND}]# Imported fleet[/] root {_terminal(manifest['root'])} "
        f"with {len(manifest['members'])} subagent run(s); cost ${cost}"
    )
    print_refs(repo.path, target)
    for member in manifest["members"]:
        kind = f" ({_terminal(member['agent_type'])})" if member["agent_type"] else ""
        console.print(f"  {_terminal(member['ref'])}{kind} -> {_terminal(member['run_id'])}")


__all__ = ["FLEET_HELP", "add_extra_args", "check_fleet", "import_fleet"]
