"""What ``tine review create`` and ``tine review add`` can put in a Review version."""

from __future__ import annotations

import argparse


def change_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--code-repo", action="append", default=[], metavar="NAME[=PROJECT]",
                        help="A repository the Review spans (repeatable)")  # fmt: skip
    parser.add_argument("--reviewer", action="append", default=[], metavar="HEX",
                        help="A further reviewer's Ed25519 public key (repeatable)")  # fmt: skip
    parser.add_argument("--gate", action="append", default=[], metavar="NAME",
                        help="A gate the Review must pass (repeatable)")  # fmt: skip


def add_version_parser(actions: argparse._SubParsersAction) -> argparse.ArgumentParser:
    add = actions.add_parser("add", help="Sign the next version with what is added")
    add.add_argument("review_id", help="The Review to add to")
    change_args(add)
    add.add_argument("--run", action="append", default=[], metavar="OID",
                     help="A run to add as a subject (repeatable)")  # fmt: skip
    add.add_argument("--commit", action="append", default=[], metavar="SHA",
                     help="A git commit to add as a subject (repeatable)")  # fmt: skip
    add.add_argument(
        "--at", metavar="NAME", help="The code repo of --run/--commit (default: first)"
    )
    add.add_argument("--finding", action="append", default=[], metavar="SEVERITY:MESSAGE",
                     help="A finding to record (repeatable)")  # fmt: skip
    add.add_argument("--resolve", action="append", default=[], metavar="FINDING_ID",
                     help="Mark this finding resolved (repeatable)")  # fmt: skip
    add.add_argument("--monitor", choices=("risk", "intent-drift", "coverage"),
                     help="The monitor whose score to record")  # fmt: skip
    add.add_argument("--scorer", default="manual", help="What produced the score (default manual)")
    add.add_argument("--score", help="The monitor's score")
    add.add_argument("--threshold", help="The score the monitor passes at")
    add.add_argument("--verdict", metavar="FILE", help="A tine-eval-verdict/1 to take it from")
    return add


__all__ = ["add_version_parser", "change_args"]
