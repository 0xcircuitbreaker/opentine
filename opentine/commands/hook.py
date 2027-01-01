"""``tine hook install|uninstall|status``: capture every agent session, zero-config.

``tine hook install --global --repo PATH`` adds one session-end hook to each
agent CLI's own user-level hook file (see :mod:`opentine.commands.hook_agents`), so
every finished Claude Code, Codex or Gemini CLI session is imported into the
repository with ``tine import latest --from-default-location --session-from-stdin``. ``--agent``
narrows it (repeatable), ``--dry-run`` prints the change instead of making it,
and ``uninstall`` removes only what ``install`` added. Installing twice changes
nothing; a user's other hooks are never edited. ``status`` (no ``--global``
needed) lists the events each CLI has opentine commands on. ``--agent hermes``
only prints a ``config.yaml`` snippet (:mod:`opentine.commands.hook_hermes`).
``tine hook event --repo PATH`` is what the plugin's subagent hooks run: it
journals one payload read from stdin (:mod:`opentine._hook_journal`).
``tine hook capture --agent NAME --repo PATH`` is the generic per-turn protocol
``opentine-hook/1`` (:mod:`opentine._hook_protocol`); ``tine enable`` points the
agent CLIs at it. ``tine hook resume --agent A --session ID --message TEXT``
continues an ended Codex, Gemini CLI or Claude Code session with its own resume
command (:mod:`opentine._hook_resume`).
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from opentine._enable_native import NATIVE
from opentine._enable_shims import SHIM_MARKER
from opentine._hook_dialects import HINTS
from opentine.commands.common import BRAND, _terminal, console
from opentine.commands.enable import COMMANDS as ENABLE_COMMANDS
from opentine.commands.enable import add_enable_parsers
from opentine.commands.errors import error
from opentine.commands.hook_agents import (
    AGENTS,
    MARKER,
    read_config,
    with_ours,
    without_ours,
    write_config,
)
from opentine.commands.hook_hermes import hermes, hermes_row
from opentine.commands.json import emit
from opentine.commands.json_agent import add_json, wants_json


def add_hook_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    add_enable_parsers(subparsers)  # ``tine enable``/``disable`` (per-turn shims)
    parser = subparsers.add_parser(
        "hook", help="Install agent-CLI hooks that import every finished session"
    )
    parser.add_argument(
        "action",
        choices=("install", "uninstall", "status", "event", "capture", "resume"),
        help="install, uninstall or status; event, capture and resume are what hooks run",
    )
    parser.add_argument(
        "--global", dest="global_", action="store_true",
        help="Edit the user-level hook files (the only scope supported)",
    )  # fmt: skip
    parser.add_argument(
        "--agent", action="append", choices=sorted([*AGENTS, *NATIVE, "hermes", "generic"]),
        help="Only this agent CLI (repeatable; default: every one); capture: the sender",
    )  # fmt: skip
    parser.add_argument("--repo", help="v3 repository the sessions are imported into (install)")
    parser.add_argument("--dry-run", action="store_true", help="Show the change, write nothing")
    parser.add_argument(
        "--event", choices=HINTS,
        help="capture: the agent's event name, for CLIs whose payload omits it",
    )  # fmt: skip
    parser.add_argument("--session", metavar="ID", help="resume: the agent's session id")
    parser.add_argument("--message", metavar="TEXT", help="resume: the prompt to continue with")
    add_json(parser, "install, uninstall or status rows (tine-cli-hook-1)")
    parser.set_defaults(json_protocol=("event", "capture", "resume"))  # stdout is the hook's
    return parser


def _fail(message: str) -> SystemExit:
    return error(message)


def _repo(value: str | None) -> Path:
    if not value:
        raise _fail("pass --repo PATH: the existing repository to record sessions into")
    from opentine.repo import Repo

    path = Path(value).expanduser().resolve()
    try:
        return Path(Repo.open(path).path).resolve()
    except (OSError, ValueError) as exc:
        raise _fail(f"not an opentine repository: {_terminal(path)} ({_terminal(exc)})") from exc


def _ours_by_event(document: dict) -> list[str]:
    """The hook events holding an opentine command: import, per-turn capture or journal."""
    hooks = document.get("hooks") if isinstance(document.get("hooks"), dict) else {}
    found = []
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            inner = group.get("hooks") if isinstance(group, dict) else None
            text = json.dumps(inner) if isinstance(inner, list) else ""
            if any(mark in text for mark in (MARKER, SHIM_MARKER, "opentine.cli")):
                found.append(str(event))
                break
    return found


def cmd_hook(args: argparse.Namespace) -> None:
    if args.action == "event":  # run by an agent CLI: the payload is on stdin only
        from opentine._hook_journal import run_event

        raise SystemExit(run_event(args.repo))
    if args.action == "capture":  # opentine-hook/1: JSON on stdin, JSON on stdout
        from opentine._hook_protocol import run_capture

        raise SystemExit(run_capture(args.repo, (args.agent or ["generic"])[-1], hint=args.event))
    if args.action == "resume":  # an ended session, by its CLI's own resume command
        from opentine._hook_resume import run

        try:
            agent = (args.agent or [""])[-1]
            raise SystemExit(run(agent, args.session, args.message, args.repo, args.dry_run))
        except (OSError, ValueError) as exc:
            raise _fail(str(exc)) from exc
    if set(args.agent or []) & {"generic", *NATIVE}:
        raise _fail("--agent generic/copilot/droid/antigravity only apply to `tine hook "
                    "capture` (`tine enable` installs their per-turn hooks)")  # fmt: skip
    if not args.global_ and args.action != "status":
        raise _fail("pass --global: hooks are installed in your user-level agent settings")
    names = args.agent or sorted([*AGENTS, "hermes"])
    repo = _repo(args.repo) if args.action == "install" else None
    rows = [_apply(name, args, repo) for name in names]
    failed = any(row["state"] == "refused" for row in rows)
    if wants_json(args):
        emit({"command": "hook", "action": args.action, "agents": rows, "ok": not failed})
    else:
        for row in rows:
            _show(row, args.action, repo)
        if args.action == "install" and "codex" in names and not args.dry_run:
            console.print("Codex asks you to review and trust a new hook the next time it starts.")
    if failed:
        raise SystemExit(1)


def _apply(name: str, args: argparse.Namespace, repo: Path | None) -> dict[str, Any]:
    """Install, remove or read one agent's hooks; what happened, as one row."""
    if name == "hermes":
        return hermes_row(args.action, repo)
    agent = AGENTS[name]
    path = agent.config()
    row: dict[str, Any] = {"agent": name, "path": str(path)}
    try:
        document = read_config(path)
        if args.action == "status":
            events = _ours_by_event(document)
            return {**row, "state": "installed" if events else "not installed", "events": events}
        if args.action == "install":
            assert repo is not None
            updated = with_ours(document, agent, repo)
        else:
            updated, _ = without_ours(document)
        if updated == document:
            return {**row, "state": "unchanged"}
        if args.dry_run:
            return {**row, "state": "preview", "hooks": updated.get("hooks", {})}
        fresh = args.action == "install" and not without_ours(document)[1]
        backup = write_config(path, updated, fresh=fresh)
        if repo is not None:  # 0.85: a hook file inside the repository is a default pin
            from opentine._integrity_defaults import pin

            pin(repo.parent, path, "hook")
        row["state"] = "installed" if args.action == "install" else "removed"
        return {**row, "backup": str(backup)} if backup else row
    except (OSError, ValueError) as exc:
        return {**row, "state": "refused", "reason": str(exc)}


def _show(row: dict[str, Any], action: str, repo: Path | None) -> None:
    name, state, path = row["agent"], row["state"], _terminal(row["path"])
    if name == "hermes":
        hermes(action, repo)
    elif action == "status" and state != "refused":
        shown = ",".join(row["events"]) or state
        console.print(f"  {name:<12} {shown:<30} {path}", markup=False)
    elif state == "refused":
        console.print(f"  [red]{name:<12} refused[/]        {_terminal(row['reason'])}")
    elif state == "preview":
        console.print(f"[{BRAND}]# Would write[/] {path}")
        console.print(json.dumps(row["hooks"], indent=2), markup=False)
    else:
        note = f" (backup: {_terminal(row['backup'])})" if "backup" in row else ""
        console.print(f"  {name:<12} {state:<14} {path}{note}")


COMMANDS: dict[str, Callable[[argparse.Namespace], None]] = {"hook": cmd_hook, **ENABLE_COMMANDS}

__all__ = ["COMMANDS", "add_hook_parser", "cmd_hook"]
