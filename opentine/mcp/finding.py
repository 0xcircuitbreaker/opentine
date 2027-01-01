"""Finding a saved run by the id it holds, when its file is not named after it.

``list_runs`` gives each run's stored id, so every tool that takes a run id must
accept it. Reading an id means loading the file, so the search is bounded by the same
number of runs and bytes as the listing, newest first.
"""

from __future__ import annotations

from pathlib import Path

from opentine._usage_error import UsageError
from opentine.core import Run, short_id
from opentine.mcp.safety import clip, confined_run


def by_stored_id(run_id: str, root: Path, paths: list[Path]) -> Path:
    """The one file in *paths* whose run has *run_id* (or its short form) as its id."""
    from opentine.mcp_server import MAX_MCP_LIST_RUNS, MAX_MCP_SUMMARY_BYTES

    budget = MAX_MCP_SUMMARY_BYTES
    files = [found for path in paths if run_id and (found := confined_run(root, path))]
    files.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    matches: list[Path] = []
    for path in files[:MAX_MCP_LIST_RUNS]:
        budget -= path.stat().st_size
        if budget < 0:
            break
        try:
            held = Run.load(path).id
        except Exception:  # noqa: BLE001 - list_runs shows an unreadable file as corrupt
            continue
        if run_id in (held, short_id(held)):
            matches.append(path)
    if len(matches) > 1:
        raise UsageError(
            f"{len(matches)} saved files hold run {clip(run_id, 80)}; pass the path from list_runs"
        )
    if not matches:
        raise FileNotFoundError(f"Run not found: {run_id}")
    return matches[0]


__all__ = ["by_stored_id"]
