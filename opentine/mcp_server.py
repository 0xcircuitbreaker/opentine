"""Optional MCP server exposing opentine run history and fork tools."""

from __future__ import annotations

import math
import sys
from itertools import islice
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine._step_text import models_of, step_words
from opentine._usage_error import UsageError
from opentine.core import Run
from opentine.mcp.finding import by_stored_id
from opentine.mcp.readonly import ReadOnlyTools, writes_allowed
from opentine.mcp.safety import MAX_MCP_RUN_BYTES as MAX_MCP_RUN_BYTES
from opentine.mcp.safety import clip as _clip
from opentine.mcp.safety import confined_run as _confined_run
from opentine.mcp.safety import construct, safe_errors, scrubbed, server_class, total_bytes
from opentine.mcp.safety import hidden_name as _hidden_name

MAX_MCP_SCAN_RUNS = 5_000
MAX_MCP_LIST_RUNS = 200
MAX_MCP_SUMMARY_BYTES = 64 * 1024 * 1024
MAX_MCP_RENDER_STEPS = 1_000
MAX_MCP_TEXT_CHARS = 256_000
#: Largest run an MCP ``fork_run`` copies. Every call writes a new artifact the
#: size of its source, and the caller is a model reading untrusted run content.
MAX_MCP_FORK_BYTES = 32 * 1024 * 1024
MAX_MCP_RUNS_DIR_BYTES = 1024 * 1024 * 1024


def _scan_runs(root: Path) -> tuple[list[Path], bool]:
    paths = list(islice(root.glob("*.tine"), MAX_MCP_SCAN_RUNS + 1))
    return paths[:MAX_MCP_SCAN_RUNS], len(paths) > MAX_MCP_SCAN_RUNS


def _bounded_text(lines: list[str]) -> str:
    rendered, marker = "\n".join(lines), "\n... (truncated)"
    if len(rendered) <= MAX_MCP_TEXT_CHARS:
        return rendered
    return rendered[: MAX_MCP_TEXT_CHARS - len(marker)] + marker


def find_run(run_id: str, runs_dir: str | Path = ".tine_runs") -> Path:
    """Find a run inside ``runs_dir`` by relative path, exact id, or file-name prefix."""
    root = Path(runs_dir).resolve()
    for candidate in (root / run_id, root / f"{run_id}.tine"):
        if found := _confined_run(root, candidate):
            return found
    paths, truncated = _scan_runs(root)
    if truncated:
        raise ValueError("too many saved runs for prefix lookup; use an exact run id")
    matches = [
        found
        for path in sorted(paths)
        if run_id and path.stem.startswith(run_id) and (found := _confined_run(root, path))
    ]
    if len(matches) > 1:
        raise UsageError(f"Ambiguous run id prefix: {_clip(run_id, 80)}")
    return matches[0] if matches else by_stored_id(run_id, root, paths)


def list_run_summaries(runs_dir: str | Path = ".tine_runs") -> list[dict[str, Any]]:
    """Return compact metadata for MCP clients that need a run picker."""
    root = Path(runs_dir).resolve()
    if not root.exists():
        return []
    summaries: list[dict[str, Any]] = []
    paths, truncated = _scan_runs(root)
    found = [run for path in paths if (run := _confined_run(root, path))]
    # A name hiding characters can neither be shown cleaned (it would not resolve)
    # nor shown as is (it reaches the client's model): leave it out, counted.
    candidates = [p for p in found if not _hidden_name(p.relative_to(root).as_posix())]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    truncated |= len(candidates) > MAX_MCP_LIST_RUNS
    total_bytes = 0
    for path in candidates[:MAX_MCP_LIST_RUNS]:
        size = path.stat().st_size
        if total_bytes + size > MAX_MCP_SUMMARY_BYTES:
            truncated = True
            break
        total_bytes += size
        try:
            saved = Run.load(path)
            cost = float(saved.total_cost)
            if not math.isfinite(cost):
                raise ValueError("non-finite run cost")
            summaries.append(
                {
                    "id": _clip(saved.id),
                    "status": saved.status.value,
                    "model": _clip(models_of(saved)),
                    "steps": len(saved.steps),
                    "cost": cost,
                    # Relative to the runs directory: a model needs no host layout.
                    "path": path.relative_to(root).as_posix(),
                    "forked_from": _clip(saved.metadata.get("forked_from"), 120)
                    if saved.metadata.get("forked_from")
                    else None,
                }
            )
        except Exception:
            relative = path.relative_to(root).as_posix()
            summaries.append({"id": _clip(path.stem), "status": "corrupt", "path": relative})
    if skipped := len(found) - len(candidates):
        summaries.append({"id": None, "status": "hidden-name", "skipped": skipped})
    if truncated:
        summaries.append({"id": None, "status": "truncated", "limit": MAX_MCP_LIST_RUNS})
    return summaries


def format_run_for_llm(run: Run) -> str:
    """Render a run as concise text that an IDE agent can use as context."""
    steps = (run := scrubbed(run)).steps  # legacy runs may hold unredacted secrets
    lines = [
        f"Run: {_clip(run.id)}",
        f"Status: {run.status.value}",
        f"Model: {_clip(models_of(run))}",
        f"Steps: {len(steps)}",
        f"Cost: ${run.total_cost:.4f}",
    ]
    if run.metadata.get("forked_from"):
        lines.append(
            f"Forked from: {_clip(run.metadata['forked_from'], 100)} "
            f"at {_clip(run.metadata.get('fork_point'), 100)}"
        )
    lines.append("")
    for idx, step in enumerate(steps[:MAX_MCP_RENDER_STEPS]):
        lines.append(f"{idx}. {step.kind.value} {_clip(step.id, 80)}: {_clip(step_words(step))}")
    if len(steps) > MAX_MCP_RENDER_STEPS:
        lines.append(f"... ({len(steps) - MAX_MCP_RENDER_STEPS} steps omitted)")
    return _bounded_text(lines)


def fork_run_file(
    run_id: str,
    from_step: int,
    *,
    runs_dir: str | Path = ".tine_runs",
    save: str | Path | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    """Fork a saved run and return metadata for MCP clients."""
    if type(from_step) is not int:
        raise TypeError("from_step must be an integer")
    if reason is not None and (not isinstance(reason, str) or len(reason) > 4_096):
        raise UsageError("fork reason must be at most 4096 characters")
    path = find_run(run_id, runs_dir)
    if path.stat().st_size > MAX_MCP_FORK_BYTES:
        raise ValueError(f"run is too large to fork over MCP (over {MAX_MCP_FORK_BYTES} bytes)")
    held, full = _scan_runs(Path(runs_dir).resolve())
    if full:
        raise ValueError(f"the runs directory already holds {MAX_MCP_SCAN_RUNS} runs")
    if total_bytes(held) + path.stat().st_size > MAX_MCP_RUNS_DIR_BYTES:
        raise ValueError(f"the runs directory already holds {MAX_MCP_RUNS_DIR_BYTES} bytes of runs")
    run = Run.load(path)
    if from_step < 0 or from_step >= len(run.steps):
        raise IndexError(f"Step index {from_step} out of range")

    fork_step = run.steps[from_step]
    forked = run.fork(fork_step.id, intent={"reason": reason} if reason else None)
    if reason:
        forked.metadata["fork_reason"] = reason

    out = Path(save) if save else Path(runs_dir) / f"{forked.id}.tine"
    _safe_write.make_dir(out.parent)
    if out.exists():
        raise FileExistsError(f"refusing to overwrite existing run artifact: {out}")
    forked.save(out)
    return {
        "new_run_id": forked.id,
        "forked_from": _clip(run.id),
        "fork_point": _clip(fork_step.id, 120),
        "path": str(out),
    }


def diff_runs_text(run_a: str, run_b: str, runs_dir: str | Path = ".tine_runs") -> str:
    """Return a side-by-side text diff of two saved runs."""
    a = Run.load(find_run(run_a, runs_dir))
    b = Run.load(find_run(run_b, runs_dir))
    left_steps, right_steps = a.steps, b.steps
    lines = [f"Diff: {_clip(a.id)} vs {_clip(b.id)}"]
    max_steps = min(max(len(left_steps), len(right_steps)), MAX_MCP_RENDER_STEPS)
    for idx in range(max_steps):
        sa = left_steps[idx] if idx < len(left_steps) else None
        sb = right_steps[idx] if idx < len(right_steps) else None
        left = f"{sa.kind.value}:{_clip(sa.id, 80)}" if sa else "---"
        right = f"{sb.kind.value}:{_clip(sb.id, 80)}" if sb else "---"
        marker = "=" if sa and sb and sa.id == sb.id else "!"
        lines.append(f"{idx:03d} {marker} {left:<22} {right}")
    omitted = max(len(left_steps), len(right_steps)) - max_steps
    if omitted:
        lines.append(f"... ({omitted} step pairs omitted)")
    return _bounded_text(lines)


def create_server(
    runs_dir: str | Path = ".tine_runs",
    repo_path: str | Path = ".",
    *,
    read_only: bool | None = None,
    check: Any = None,  # called before every tool and resource; it may refuse
):
    """Create an MCP server; read tools only unless ``read_only=False`` or opted in."""
    mcp = safe_errors(server := construct(server_class(), "opentine"))  # 0.47: + MCP tasks
    writes = writes_allowed() if read_only is None else not read_only  # opt-in only
    mcp = ReadOnlyTools(mcp, allow_writes=writes, check=check)  # the registry's tools for this mode

    @mcp.tool()
    def list_runs() -> list[dict[str, Any]]:
        """List saved opentine runs. The other tools take a listed run's id or path."""
        return list_run_summaries(runs_dir)

    @mcp.tool()
    def show_run(run_id: str) -> str:
        """Show a saved run as LLM-readable text."""
        return format_run_for_llm(Run.load(find_run(run_id, runs_dir)))

    @mcp.tool()
    def fork_run(run_id: str, from_step: int, reason: str | None = None) -> dict[str, Any]:
        """Fork a run from a step index."""
        forked = fork_run_file(run_id, from_step, runs_dir=runs_dir, reason=reason)
        return {**forked, "path": Path(forked["path"]).name}  # relative to the runs dir

    @mcp.tool()
    def diff_runs(run_a: str, run_b: str) -> str:
        """Diff two saved opentine runs."""
        return diff_runs_text(run_a, run_b, runs_dir)

    @mcp.resource("run://{run_id}")
    def run_resource(run_id: str) -> str:
        """Expose a run as an MCP resource."""
        return format_run_for_llm(Run.load(find_run(run_id, runs_dir)))

    from opentine.mcp.actions import register_actions_and_repository

    register_actions_and_repository(mcp, runs_dir, repo_path)  # + the generated tools
    return server


def main() -> None:  # pragma: no cover - exercised manually with MCP clients
    create_server(read_only=not writes_allowed(sys.argv[1:])).run()


if __name__ == "__main__":  # pragma: no cover
    main()
