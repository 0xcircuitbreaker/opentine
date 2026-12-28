"""Parsers and the command table for the git-style porcelain verbs (0.12).

``remote``, ``pull``, ``branch``, ``verify-tag``, ``reflog``, ``reset``,
``config``, ``log``, ``rebase`` and ``cherry-pick`` act on a v3 repository and
route through ``repo_cli.REPO_COMMANDS``. ``tag`` (v3 form) shares the legacy
``tag`` parser and is routed by ``_cli_unify``.
"""

from __future__ import annotations

import argparse

from opentine._repo_cli_keys import add_key_args
from opentine.commands.bundle import COMMANDS as BUNDLE_COMMANDS
from opentine.commands.bundle import add_bundle_parsers
from opentine.commands.git_log import cmd_log
from opentine.commands.git_refs import (
    cmd_branch,
    cmd_config,
    cmd_reflog,
    cmd_remote,
    cmd_reset,
    cmd_verify_tag,
)
from opentine.commands.git_rewrite import cmd_cherry_pick, cmd_rebase
from opentine.commands.git_sync import cmd_pull
from opentine.commands.json_agent import add_json
from opentine.commands.log_follow import add_follow_args
from opentine.commands.remote_login import add_login_parser

COMMANDS = {
    "branch": cmd_branch,
    "cherry-pick": cmd_cherry_pick,
    "config": cmd_config,
    "log": cmd_log,
    "pull": cmd_pull,
    "rebase": cmd_rebase,
    "reflog": cmd_reflog,
    "remote": cmd_remote,
    "reset": cmd_reset,
    "verify-tag": cmd_verify_tag,
    **BUNDLE_COMMANDS,
}


def _common(parser: argparse.ArgumentParser, *, json: bool = True) -> None:
    parser.add_argument("--repo", default=".")
    if json:
        parser.add_argument("--json", action="store_true", help="Emit a JSON object instead")


def _project_id(value: str) -> str:
    from opentine._project_rules import PROJECT_ID

    if not PROJECT_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("a project id is [a-z0-9][a-z0-9._-]{0,63}")
    return value


def add_git_parsers(sub: argparse._SubParsersAction) -> None:
    add_bundle_parsers(sub)
    remote = sub.add_parser("remote", help="Manage named remotes (stored in .tine/porcelain.json)")
    actions = remote.add_subparsers(dest="remote_action")
    add = actions.add_parser("add", help="Add a remote")
    add.add_argument("name", help="The new remote's name")
    add.add_argument("url", help="The remote's URL")
    add.add_argument("--tenant")
    add.add_argument("--token-file", metavar="PATH", help="Read the bearer token from PATH")
    add.add_argument("--project", type=_project_id, metavar="PROJECT_ID",
                     help="Pin the remote's project (tine project show/push check it)")  # fmt: skip
    actions.add_parser("remove", help="Remove a remote").add_argument("name",
        help="The remote to remove")  # fmt: skip
    rename = actions.add_parser("rename", help="Rename a remote")
    rename.add_argument("name", help="The remote's current name")
    rename.add_argument("new_name", help="Its new name")
    actions.add_parser("ls", help="List remotes")
    for name in ("add", "remove", "rename", "ls"):  # 0.99.12: tine-cli-remote-1
        add_json(actions.choices[name], "the remotes")
    add_login_parser(actions)
    _common(remote)

    pull = sub.add_parser("pull", help="Fetch, then fast-forward the local ref (never merges)")
    pull.add_argument("remote", nargs="?", help="A remote name or URL (default: origin)")
    pull.add_argument("--ref", default="heads/main", help="The ref to pull (default heads/main)")
    pull.add_argument("--tenant")
    pull.add_argument("--token",
        help="Bearer token (visible to ps and shell history; prefer --token-file)")  # fmt: skip
    pull.add_argument("--token-file", metavar="PATH")
    pull.add_argument("--allow-insecure", action="store_true")
    pull.add_argument("--depth", type=int,
                      help="Fetch only this many levels of event history (shallow)")  # fmt: skip
    _common(pull)

    branch = sub.add_parser("branch", help="List, create or delete heads/* branches")
    branch.add_argument("name", nargs="?", help="The branch to create (omit to list)")
    branch.add_argument("start", nargs="?", help="Run or ref to point at (default heads/main)")
    branch.add_argument("-d", "--delete", metavar="NAME", help="Delete this branch")
    branch.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="Include runs, experiments, remotes",
    )
    branch.add_argument("-f", "--force", action="store_true",
                        help="Move an existing branch, or delete a protected one")  # fmt: skip
    _common(branch)

    verify_tag = sub.add_parser("verify-tag", help="Verify a signed tag (tine tag -s)")
    verify_tag.add_argument("name", help="The tag to verify")
    add_key_args(verify_tag, signing=False)
    _common(verify_tag)

    reflog = sub.add_parser("reflog", help="Show where a ref has pointed")
    reflog.add_argument("ref", nargs="?", default="heads/main",
                        help="The ref to show (default heads/main)")  # fmt: skip
    reflog.add_argument("--limit", type=int, default=50,
                        help="Show at most this many entries (default 50)")  # fmt: skip
    _common(reflog)

    reset = sub.add_parser("reset", help="Point a ref at a run (compare-and-swap)")
    reset.add_argument("ref", help="The ref to move")
    reset.add_argument("target", help="A run oid or a ref")
    reset.add_argument("--expect", metavar="OID", help="Refuse unless the ref holds this oid")
    _common(reset)

    config = sub.add_parser(
        "config",
        help="Get or set porcelain settings and aliases; set|get|unset user settings",
        epilog="User settings (not per repository): tine config set output.format json|text",
    )
    config.add_argument("key", nargs="?", help="A repository key, or set|get|unset")
    config.add_argument("value", nargs="?", help="The value to set (omit to read the key)")
    config.add_argument("setting_value", nargs="?", help=argparse.SUPPRESS)
    config.add_argument("--list", "-l", action="store_true", help="List every setting")
    config.add_argument("--unset", action="store_true", help="Remove the key")
    config.add_argument("--trust", action="store_true", help="Trust this repo's porcelain file")
    _common(config)

    log = sub.add_parser("log", help="Run history; --graph forks, --search, --legacy lists all")
    log.add_argument("ref", nargs="?",
                     help="The ref or run (default heads/main) whose events to list, or whose "
                     "fork history with --graph or --oneline")  # fmt: skip
    log.add_argument("--graph", action="store_true", help="Draw forks as a tree")
    log.add_argument("--all", action="store_true", help="Every run ref, not just one")
    log.add_argument("--oneline", action="store_true", help="One line per run")
    log.add_argument("--limit", type=int, default=None,
                     help="Show at most this many events, or runs with --oneline")  # fmt: skip
    log.add_argument("--commit", metavar="SHA", help="Runs behind a git commit (tine git log)")
    log.add_argument("--pr", type=int, metavar="N", help="Runs behind a GitHub PR (tine git log)")
    add_follow_args(log)  # 0.77: tine log -f
    _common(log)

    rebase = sub.add_parser("rebase", help="Deprecated: tine fork RUN --onto MODEL")
    rebase.add_argument("run", help="The run or ref to fork")
    # `--onto` first: usage and errors name the canonical `tine fork RUN --onto MODEL`.
    rebase.add_argument("--onto", "--onto-model", dest="onto_model", required=True, metavar="MODEL",
                        help="The model the fork continues on")  # fmt: skip
    rebase.add_argument("--from-step", default="1", help="Keep steps 1..N (default 1)")
    rebase.add_argument("--prompt", help="Also override the prompt")
    rebase.add_argument("--ref", help="Default experiments/rebase/<id>")
    rebase.add_argument("--force", action="store_true", help="Move an existing --ref")
    _common(rebase)

    pick = sub.add_parser("cherry-pick", help="Copy one step onto the end of another run")
    pick.add_argument("pick", metavar="RUN:STEP", help="The step to copy")
    pick.add_argument("--onto", required=True, metavar="RUN", help="The run or ref to copy it onto")
    pick.add_argument("--ref", help="Default experiments/cherry-pick/<id>")
    pick.add_argument("--force", action="store_true", help="Move an existing --ref")
    _common(pick)


__all__ = ["COMMANDS", "add_git_parsers"]
