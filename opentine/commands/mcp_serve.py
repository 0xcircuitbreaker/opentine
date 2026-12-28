"""``tine mcp serve``: the repository's MCP server on stdin and stdout.

``tine mcp serve [--repo PATH] [--allow-writes]`` opens one repository and
answers MCP requests until stdin closes (exit 0). It is the server of
``python -m opentine.mcp_server`` (:mod:`opentine.mcp_server`), started from the
repository's root, so ``.tine_runs`` and relative paths mean the same whatever
directory the client launched it in. A ``.tine_runs`` that links out of the
repository is another project's: every call is refused while it does.

Only read tools are listed. ``--allow-writes`` adds the tools that fork, resume,
evaluate and attest; the ``OPENTINE_MCP_ALLOW_WRITES`` variable of the older
entry point is not read here, so a client's inherited environment cannot turn
them on. No tool promotes a run, moves an existing ref or purges anything
(docs/SECURITY_MODEL.md "MCP server"). Diagnostics go to stderr: stdout is the
protocol channel.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from pathlib import Path
from typing import Any

from opentine.commands.errors import fail

RUNS = ".tine_runs"


def add_mcp_parser(sub: Any) -> None:
    parser = sub.add_parser("mcp", help="Serve this repository to an MCP client (stdio)")
    verbs = parser.add_subparsers(dest="mcp_command", required=True)
    serve = verbs.add_parser("serve", help="Answer MCP requests on stdin and stdout (read-only)")
    serve.add_argument(
        "--repo",
        default=".",
        metavar="PATH",
        help="The repository to serve; nothing outside it is read (default: discover from the "
        "current directory)",
    )
    serve.add_argument(
        "--allow-writes",
        action="store_true",
        help="Also offer the tools that fork, resume, evaluate and attest runs",
    )


def _root(repo: str) -> Path:
    from opentine.repo import Repo

    path = Path(Repo.open(repo).path).resolve()
    return path.parent if path.name == ".tine" else path  # a bare repository is its own root


def cmd_mcp(args: argparse.Namespace) -> None:
    from opentine.mcp.confine import own_runs_dir
    from opentine.mcp_server import create_server

    try:
        root = _root(args.repo)
    except (OSError, ValueError) as exc:
        fail(exc, prefix="mcp serve: ", cause=exc)
    os.chdir(root)
    try:
        with contextlib.redirect_stdout(sys.stderr):  # nothing but the protocol on stdout
            server = create_server(RUNS, ".", read_only=not args.allow_writes,
                                   check=lambda: own_runs_dir(root, RUNS))  # fmt: skip
    except RuntimeError as exc:
        fail(f"{exc} (pip install 'opentine[mcp]')", prefix="mcp serve: ", cause=exc)
    with contextlib.suppress(KeyboardInterrupt):
        server.run()


COMMANDS = {"mcp": cmd_mcp}

__all__ = ["COMMANDS", "add_mcp_parser", "cmd_mcp"]
