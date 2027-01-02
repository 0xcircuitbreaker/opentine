"""``tine export html RUN [-o FILE.html] [--force] [--open]``: write a run as one static HTML page.

The page is self-contained (no network request, no script) and deterministic,
so it can be attached to an issue or archived where opentine is not installed.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

from opentine._codec_io import atomic_write_bytes
from opentine._cost_known import run_known
from opentine.commands.common import _terminal, console
from opentine.commands.errors import fail
from opentine.commands.explain import COMMANDS as EXPLAIN_COMMANDS
from opentine.commands.explain import add_explain_parser
from opentine.commands.flags import _require_output_slot
from opentine.commands.json import emit
from opentine.commands.json_agent import add_json, wants_json
from opentine.commands.ui import COMMANDS as UI_COMMANDS
from opentine.commands.ui import add_ui_parser


def add_view_parser(sub: Any) -> None:
    view = sub.add_parser("view", help="Write a run as one self-contained HTML page")
    view.add_argument("run_id", metavar="RUN", help="Run id, prefix, .tine path, or repository ref")
    view.add_argument("--repo", metavar="PATH", help="A v3 repository (default: discover from .)")
    view.add_argument(
        "-o", "--output", metavar="FILE", help="HTML file to write (default: RUN-ID.html)"
    )
    view.add_argument("--force", action="store_true", help="Replace an existing file")
    view.add_argument("--open", action="store_true", help="Open the page in a web browser")
    add_json(view, "the page written (tine-cli-export-html-1)")
    add_explain_parser(sub)  # its sibling: the same run, summarised as text
    add_ui_parser(sub)  # and the served, interactive viewer


def _file_name(run_id: str) -> str:
    """``ID.html``: 12 digits of the id, in characters every system allows in a file name."""
    return re.sub(r"[^A-Za-z0-9_-]", "-", run_id.rpartition(":")[2][:12] or "run") + ".html"


def cmd_view(args: argparse.Namespace) -> None:
    from opentine._view_html import render_run
    from opentine.commands.execute import _loaded_run
    from opentine.commands.unify import repository_run

    run = repository_run(args) or _loaded_run(args.run_id)[1]
    target = Path(args.output or _file_name(run.id))
    _require_output_slot(target, args.force)
    page = render_run(run, cost=run_known(run).text())
    try:
        atomic_write_bytes(target, page.encode("utf-8"))
    except OSError as exc:
        fail(f"Cannot write {target}: {exc}", cause=exc)
    if wants_json(args):
        emit({"command": "export html", "run_id": run.id, "path": str(target),
              "bytes": len(page.encode("utf-8"))})  # fmt: skip
    else:
        console.print(f"Wrote {_terminal(target)}")
    if args.open:
        import webbrowser

        webbrowser.open(target.resolve().as_uri())


COMMANDS = {"view": cmd_view, **EXPLAIN_COMMANDS, **UI_COMMANDS}

__all__ = ["COMMANDS", "add_view_parser", "cmd_view"]
