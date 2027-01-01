"""``tine rewind RUN[@STEP]``: restore the files a run changed, as of a step.

A dry run by default: it lists what would change, what cannot be recovered
from the run (and why), what lies outside the target root, and what the user
changed since the run. ``--apply`` writes atomically and refuses every write
when any file has changed since the run, unless ``--force``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, NoReturn

from opentine._file_originals import KEY
from opentine._rewind import (
    Event,
    Plan,
    RewindError,
    backward,
    confined,
    forward,
    histories,
    plan_file,
)
from opentine._rewind_paths import PathGuard
from opentine._rewind_write import write_confined
from opentine.commands.common import _find_run, _resolve_step_ref, _terminal, console, resolve_run
from opentine.commands.errors import fail, note
from opentine.commands.who_render import emit_or_print

#: Characters of rebuilt files one rewind holds in memory.
MAX_TOTAL = 256 << 20


def add_rewind_parser(sub: Any) -> None:
    rewind = sub.add_parser(
        "rewind", help="Restore the files a run changed to how they were at a step"
    )
    rewind.add_argument(
        "target", metavar="RUN[@STEP]", help="Run, and the step to rewind to (default: before it)"
    )
    rewind.add_argument("--root", metavar="DIR", help="Working tree to restore (default: cwd)")
    rewind.add_argument("--apply", action="store_true", help="Write the files (default: dry run)")
    rewind.add_argument(
        "--force", action="store_true", help="Also overwrite files changed since the run"
    )
    rewind.add_argument(
        "--allow-control-dirs",
        action="store_true",
        help="Also restore into .git/, .tine/, .github/workflows/ and other VCS/CI files",
    )
    rewind.add_argument(
        "--allow-agent-config",
        action="store_true",
        help="Also restore .claude/, .mcp.json, .vscode/, .cursor/, .envrc and other agent, "
        "editor, shell and tool configuration, which can run commands or grant permissions",
    )
    rewind.add_argument(
        "--tree",
        action="store_true",
        help="Restore the step's workspace snapshot exactly (also shell changes); "
        "TARGET may be a tree id",
    )
    rewind.add_argument(
        "--repo",
        metavar="DIR",
        help="Repository with the run or snapshot",
    )
    rewind.add_argument("--json", action="store_true")


def _fail(message: str) -> NoReturn:
    fail(message, 2)


def _stored_run(args: argparse.Namespace, name: str) -> tuple[Any, str] | None:
    """The repository (``--repo``, else the one here) and object id *name* means in it."""
    from opentine.repository import Repo

    try:
        repo = Repo.open(args.repo or ".")
        return repo, resolve_run(repo, name)
    except (KeyError, OSError, ValueError):
        return None


def _refuse_held(root: Path, run: Any, name: str, stored: tuple[Any, str] | None) -> None:
    """A held run (``tine repo hold``) is kept as it was: ``--apply`` is refused (0.35)."""
    from opentine.repository._holds import refuse_held_names

    try:
        names = {name, str(run.id), stored[1] if stored else None}
        for place in (root, *((Path(stored[0].path),) if stored else ())):
            refuse_held_names(place, names, f"rewind of {name}")
    except ValueError as exc:  # HoldError, or an unreadable holds file
        _fail(str(exc))


def _read(path: Path) -> str | None:
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return "\0unreadable"


def redo(state: str, edits: list) -> str | None:
    return forward(state, Event(0, "edit", edits))


def _decide(plan: Plan, current: str | None, force: bool) -> tuple[str, str, str | None]:
    """``(status, reason, content to write)`` for one recoverable file."""
    if plan.reverse_on_disk is not None:
        if current is None:
            return "unrecoverable", "missing, and the run recorded only edits to it", None
        target = backward(current, plan.reverse_on_disk)
        if target is None and redo(current, plan.reverse_on_disk) is not None:
            return "unchanged", "", None  # the run's edits are already undone
        if target is None:
            return "unrecoverable", "the run's edits are no longer in it exactly once", None
        return ("unchanged", "", None) if target == current else ("restore", "", target)
    target = plan.target
    if current == target:
        return "unchanged", "", None
    if plan.final is not None and current == plan.final:
        return "restore", "", target
    if plan.final is None:
        reason = "the run's last content is not recorded, so a later change cannot be ruled out"
    else:
        reason = "missing now" if current is None else "changed since the run"
    return ("restore", f"forced: {reason}", target) if force else ("conflict", reason, None)


def cmd_rewind(args: argparse.Namespace) -> None:
    from opentine.commands.rewind_tree import is_tree_target, rewind_tree, step_tree
    from opentine.graph import Run

    if is_tree_target(args.target):
        rewind_tree(args, args.target, {"run": None, "step": None})
        return
    name, at, step_ref = args.target.rpartition("@") if "@" in args.target else ("", "", "")
    name = name if at else args.target
    saved = _find_run(name)
    stored = None if saved else _stored_run(args, name)
    try:
        if stored is not None:
            run = stored[0].load_run(stored[1])
        elif saved is not None:
            run = Run.load(saved)
        else:
            _fail(f"No run matches {name}")
        step_id = _resolve_step_ref(run, step_ref) if step_ref else ""
    except (OSError, ValueError, KeyError) as exc:
        _fail(f"Cannot read {name}: {exc}")
        raise  # unreachable
    until = next((i for i, step in enumerate(run.steps) if step.id == step_id), -1)
    if getattr(args, "tree", False):
        if (tree := step_tree(run, until)) is None:
            _fail(f"No workspace snapshot is linked from {args.target}")
        if args.apply:
            _refuse_held(Path(args.root or ".").resolve(), run, name, stored)
        rewind_tree(args, tree, {"run": run.id, "step": step_id or None, "step_index": until})
        return
    root = Path(args.root or ".").resolve()
    rows: dict[str, list[dict[str, Any]]] = {
        key: [] for key in ("restore", "unchanged", "conflict", "unrecoverable", "refused")
    }
    writes: list[tuple[Path, str]] = []
    store = run.metadata.get(KEY) if isinstance(run.metadata, dict) else None
    found, base = histories(run, root), root.as_posix().rstrip("/") + "/"
    guard = PathGuard(
        root,
        [key[len(base) :] for key in found if key.startswith(base)],
        control=getattr(args, "allow_control_dirs", False),
        agent=getattr(args, "allow_agent_config", False),
    )
    held = 0
    for key, events in sorted(found.items()):
        shown = key[len(base) :] if key.startswith(base) else key
        try:
            path = confined(root, key)
            if why := guard.reason(path.relative_to(root).as_posix()):
                raise RewindError(why)
        except RewindError as exc:
            rows["refused"].append({"path": shown, "reason": str(exc), "mode": "skipped"})
            continue
        plan = plan_file(key, events, until, store)
        how = {"mode": plan.mode, **({"fallback": plan.note} if plan.note else {})}
        if plan.target is None and plan.reverse_on_disk is None:
            how["mode"] = "skipped"
            rows["unrecoverable"].append({"path": shown, "reason": plan.reason, **how})
            continue
        status, reason, content = _decide(plan, _read(path), args.force)
        how["mode"] = "skipped" if status == "unrecoverable" else how["mode"]
        rows[status].append({"path": shown, "reason": reason, **how})
        if content is not None:
            writes.append((path, content))
            held += len(content)
            if held > MAX_TOTAL:
                raise RewindError(f"the rebuilt files exceed {MAX_TOTAL >> 20} MiB in all")
    blocked = bool(rows["conflict"])
    applied = bool(args.apply) and not blocked
    if applied:
        _refuse_held(root, run, name, stored)
        try:
            for path, content in writes:
                write_confined(root, path, content.encode("utf-8"))
        except (RewindError, OSError) as exc:
            _fail(f"Stopped writing: {exc}")
    payload = {
        "run": run.id,
        "step": step_id or None,
        "step_index": until,
        "root": root.as_posix(),
        "dry_run": not args.apply,
        "applied": applied,
        **{status: entries for status, entries in rows.items()},
    }
    emit_or_print(args, "rewind", payload, lambda: _human(payload, args.apply, blocked))
    if args.apply and blocked:
        raise SystemExit(1)


def _human(payload: dict[str, Any], apply: bool, blocked: bool) -> None:
    verb = "Restored" if payload["applied"] else "Would restore"
    labels = {
        "restore": verb,
        "conflict": "Changed since the run (use --force)",
        "unrecoverable": "Cannot recover from the run",
        "refused": "Refused",
    }
    for status, label in labels.items():
        for row in payload[status]:
            extra = f"  ({row['reason']})" if row["reason"] else ""
            extra += f"  [{row['mode']}" + (f": {row['fallback']}]" if "fallback" in row else "]")
            console.print(f"{label}: {_terminal(row['path'])}{_terminal(extra)}")
    if not any(payload[status] for status in labels):
        console.print("Nothing to rewind.")
    if apply and blocked:
        note("[red]Nothing written: files changed since the run.[/]")
    elif not apply and payload["restore"]:
        console.print("Dry run; pass --apply to write.")


COMMANDS = {"rewind": cmd_rewind}

__all__ = ["COMMANDS", "add_rewind_parser", "cmd_rewind"]
