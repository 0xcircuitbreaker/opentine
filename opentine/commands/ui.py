"""``tine ui [RUN] [--port N] [--open]``: a read-only local run viewer.

Serves the viewer assets in ``opentine/data/ui`` (built from ``ts/run-viewer``)
and a redacted JSON API on 127.0.0.1 only. Nothing is written and no outbound
connection is made. With RUN it shows that run (a file, or a ref or run of a
repository); otherwise every run in the runs directory (bounded by the CLI scan
limit).
"""

from __future__ import annotations

import argparse
from itertools import islice
from pathlib import Path
from typing import Any

from opentine.commands.common import MAX_CLI_SCAN_RUNS, _find_run, _runs_dir, console
from opentine.commands.errors import USAGE, fail, run_not_found
from opentine.commands.unify import repository_run


def add_ui_parser(sub: Any) -> None:
    ui = sub.add_parser("ui", help="Browse runs in a read-only local web viewer (127.0.0.1)")
    ui.add_argument(
        "run_id", metavar="RUN", nargs="?", help="Run id, prefix, .tine path, or repository ref"
    )
    ui.add_argument("--port", type=int, default=0, help="Port on 127.0.0.1 (default: any free)")
    ui.add_argument("--open", action="store_true", help="Open the viewer in a web browser")
    ui.add_argument("--repo", metavar="PATH", help="Also serve this repository's oversight queue")


def _paths(run_id: str | None) -> list[Path]:
    if run_id:
        path = _find_run(run_id)
        if not path:
            run_not_found(run_id)
        return [path]
    root = _runs_dir()
    return sorted(islice(root.glob("*.tine"), MAX_CLI_SCAN_RUNS)) if root.is_dir() else []


def cmd_ui(args: argparse.Namespace) -> None:
    from opentine._ui_server import Catalog, make_server

    if not 0 <= args.port <= 65535:
        fail(f"--port must be 0..65535, got {args.port}", USAGE)
    repo = None
    if getattr(args, "repo", None):
        from opentine.repo import Repo

        try:
            Repo.open(args.repo)  # refuse a missing repository before listening
        except (OSError, ValueError) as exc:
            fail(f"Cannot open repository: {exc}", cause=exc)
        repo = Path(args.repo)
    stored = repository_run(args) if args.run_id else None
    paths = [] if stored else _paths(args.run_id)
    catalog = Catalog(paths, repo=repo, stored=stored)
    catalog.runs()  # read every artifact once, before the first page asks
    try:
        server = make_server(catalog, args.port)
    except OSError as exc:
        fail(f"Cannot listen on 127.0.0.1:{args.port}: {exc}", cause=exc)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    console.print(f"tine ui serving {url} (read-only; Ctrl-C to stop)")
    if args.open:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


COMMANDS = {"ui": cmd_ui}

__all__ = ["COMMANDS", "add_ui_parser", "cmd_ui"]
