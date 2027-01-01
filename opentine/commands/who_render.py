"""Human and JSON output for the action commands (``who``, ``actions`` ...).

Every recorded string here is untrusted run content, so it reaches the
terminal only through ``_terminal`` (markup escaped, control bytes dropped);
``--json`` goes through the shared ``serialize``.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Callable
from typing import Any

from rich.table import Table

from opentine._actions import Action
from opentine._agent_identity import lookalike
from opentine.commands.common import BRAND, _hex12, _terminal, console
from opentine.commands.errors import note
from opentine.commands.json import emit

#: Coverage counts that mean an audit did not see everything.
_PARTIAL = ("unreadable_runs", "truncated_runs", "unreadable_calls", "redacted_commands")


def is_partial(coverage: dict[str, int]) -> bool:
    return any(coverage.get(key) for key in _PARTIAL)


def emit_or_print(
    args: argparse.Namespace, command: str, payload: dict[str, Any], human: Callable[[], None]
) -> None:
    if getattr(args, "json", False):
        emit({"command": command, **payload})
    else:
        human()


def store_hint(args: argparse.Namespace, runs: int) -> None:
    """Say so when an empty runs directory was read and a repository is right here."""
    if runs or getattr(args, "repo", None):
        return
    from opentine.repository._discovery import find_repository

    try:
        find_repository(".")
    except (OSError, ValueError):
        return
    note("[yellow]Note:[/] no runs in .tine_runs. To read the repository here, add --repo .")


def _when(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts)) if ts else "-"


def _coverage_note(coverage: dict[str, int] | None, unread: list[str] | None = None) -> None:
    """What was not fully read; *unread*: for an audit, the first runs with unread calls."""
    if not coverage:
        return
    notes = []
    if coverage.get("redacted_unmatched"):
        notes.append(
            f"{coverage['redacted_unmatched']} action(s) have redacted command text "
            "that could hide a match"
        )
    if coverage.get("redacted_commands"):
        notes.append(
            f"{coverage['redacted_commands']} command(s) were partly redacted, so a rule "
            "may not have seen the whole command (--allow-partial to accept)"
        )
    if coverage.get("unreadable_runs"):
        notes.append(f"{coverage['unreadable_runs']} run(s) could not be read")
    if coverage.get("truncated_runs"):
        notes.append(f"{coverage['truncated_runs']} run(s) hit the per-run action cap")
    if coverage.get("unreadable_calls"):
        notes.append(
            f"{coverage['unreadable_calls']} tool call(s) were recorded without a readable name, "
            "arguments or result, so what they did is not known"
        )
        if unread:
            shown = [_terminal(run) if run.endswith(".tine") else _hex12(run) for run in unread]
            more = " and others" if len(unread) > 3 else ""
            notes.append(
                f"These calls are in {', '.join(shown[:3])}{more}; "
                "pass --allow-partial to accept this"
            )
    for line in notes:
        console.print(f"[yellow]Note:[/] {line}.")


def render_groups(
    keys: list[str], groups: list[dict[str, Any]], matched: int, coverage: dict[str, int]
) -> None:
    if not groups:
        console.print(f"[dim]No matching actions across {coverage.get('runs', 0)} run(s).[/]")
        _coverage_note(coverage)
        return
    table = Table(title=f"{matched} matching action(s)", header_style=f"bold {BRAND}")
    for key in keys:
        table.add_column(key)
    trusted = any("trust" in row for row in groups)
    for column in ("actions", "errors", "runs", "first", "last", "sample runs"):
        table.add_column(
            column, justify="right" if column in ("actions", "errors", "runs") else "left"
        )
    if trusted:
        table.add_column("trust")
    for row in groups:
        table.add_row(
            *[_terminal(row[key]) for key in keys],
            str(row["actions"]),
            str(row["errors"]),
            str(row["run_count"]),
            _when(row["first"]),
            _when(row["last"]),
            ", ".join(_hex12(run) for run in row["sample_runs"]),
            *([_terminal(row.get("trust", ""))] if trusted else []),
        )
    console.print(table)
    _coverage_note(coverage)


def _detail(action: Action) -> str:
    if action.command:
        return action.command
    if action.mcp_server:
        return f"{action.mcp_server}/{action.mcp_tool}"
    return ", ".join([*action.paths, *action.hosts])


def _agent(action: Action) -> str:
    # A name that is not plain ASCII after NFKC may imitate another agent's.
    flag = " (!look-alike)" if lookalike(action.agent) else ""
    return _terminal(action.agent or "-") + flag


def render_actions(
    title: str,
    actions: list[Action],
    coverage: dict[str, int] | None,
    *,
    timeline: bool = False,
    trust: dict[str, str] | None = None,
) -> None:
    if not actions:
        console.print("[dim]No actions.[/]")
        _coverage_note(coverage)
        return
    table = Table(title=_terminal(title), header_style=f"bold {BRAND}")
    columns = (
        ("#", "time", "tool", "verb", "detail")
        if timeline
        else ("run", "agent", "trust", "model", "tool", "verb", "detail")
    )
    for column in columns:
        table.add_column(column)
    for action in actions:
        flag = " [red](error)[/]" if action.error else ""
        detail = _terminal(_detail(action)[:240]) + flag
        verbs = _terminal(",".join(action.verbs))
        if timeline:
            table.add_row(str(action.seq), _when(action.ts), _terminal(action.tool), verbs, detail)
        else:
            table.add_row(
                _hex12(action.run_id),
                _agent(action),
                _terminal((trust or {}).get(action.run_id, "unsigned")),
                _terminal(action.model or "-"),
                _terminal(action.tool),
                verbs,
                detail,
            )
    console.print(table)
    _coverage_note(coverage)


def _signatures(trust: dict[str, Any] | None) -> None:
    if not trust:
        return
    counts: dict[str, int] = {}
    for state in trust["states"].values():
        counts[state] = counts.get(state, 0) + 1
    summary = ", ".join(f"{count} {state}" for state, count in sorted(counts.items()))
    console.print(f"Signatures: {_terminal(summary or 'no runs')}.")
    for run_id in trust["unverified"]:
        state = trust["states"][run_id]
        note(f"[red]not verified[/] {_terminal(run_id[:64])}: {_terminal(state)}")


def print_audit(
    violations: list[Any],
    rules: int,
    coverage: dict[str, int],
    trust: dict | None = None,
    unread: list[str] | None = None,
) -> None:
    _signatures(trust)
    partial = is_partial(coverage)
    if not violations:
        color = "yellow" if partial else "green"
        console.print(
            f"[{color}]No violations[/] of {rules} rule(s) across {coverage['runs']} run(s)"
            + (", but not every action could be checked." if partial else ".")
        )
        _coverage_note(coverage, unread)
        return
    _coverage_note(coverage, unread)
    for violation in violations:
        action, color = violation.action, "red" if violation.rule.level == "deny" else "yellow"
        detail = action.command or ", ".join(action.paths) or action.tool
        console.print(
            f"[{color}]{violation.rule.level}[/] {_terminal(violation.rule.id)}: "
            f"{_agent(action)} {_hex12(action.run_id)} "
            f"{_terminal(action.tool)} {_terminal(detail[:200])}"
        )


__all__ = [
    "emit_or_print",
    "is_partial",
    "print_audit",
    "render_actions",
    "render_groups",
    "store_hint",
]
