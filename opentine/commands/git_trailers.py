"""``tine git trailers``: what the commit-message hook runs (``tine git install-hook``)."""

from __future__ import annotations

import argparse
from pathlib import Path

from opentine._git_link import RUN_ID, top_level
from opentine._git_link_hook import (
    add_trailers,
    configured_source,
    last_commit_time,
    runs_for_staged,
    staged_paths,
)
from opentine._git_link_runs import open_catalog
from opentine.commands.who_render import emit_or_print


def _credited(cwd: Path) -> list[str]:
    """The runs that wrote a staged file."""
    root = top_level(cwd)
    repo, runs_dir = configured_source(cwd)
    if not repo and not (runs_dir and Path(runs_dir).is_dir()):
        return []  # nothing configured: never fall back to the working tree's own runs
    catalog = open_catalog(repo or None, Path(runs_dir))
    runs = runs_for_staged(catalog.index, root, staged_paths(cwd), last_commit_time(cwd))
    # Only well-formed run ids reach the commit message: a newline in an id must
    # never add a forged trailer such as Signed-off-by.
    return [n for n in (catalog.canonical(run) for run in runs) if RUN_ID.fullmatch(n)]


def cmd_trailers(args: argparse.Namespace) -> None:
    """Append a Tine-Run trailer for each run that wrote a staged file; as text, quietly."""
    cwd = Path.cwd()
    names = [] if args.source in ("merge", "squash") else _credited(cwd)
    if names:
        add_trailers(cwd, Path(args.message_file), names)
    emit_or_print(args, "git trailers", {"runs": names}, lambda: None)


__all__ = ["cmd_trailers"]
