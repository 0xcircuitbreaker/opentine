"""What ``tine stats`` prints for an aggregate over the legacy file index."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from rich.table import Table

from opentine._cost_known import Known
from opentine.commands.common import BRAND, BRAND_DIM, _cost_str, _terminal, console
from opentine.commands.json_flow import STATS_SCOPE_NOTE


def row_cost(row: dict[str, Any]) -> str:
    """The total of one aggregate row, saying which calls it does not cover."""
    names = ("cost_total", "calls", "unknown_calls", "partial_calls", "past_promise_calls")
    return Known(*(row[name] for name in names)).text()


def _stamp(value: float | None) -> str:
    if not value:
        return "-"
    try:
        return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return "-"


def print_stats(
    totals: dict, groups: list[dict], group_by: str | None, unreadable: int, failed: int | None
) -> None:
    spread = f" (mean {_cost_str(totals['cost_mean'])}, max {_cost_str(totals['cost_max'])})"
    if totals["cost_status"] == "unknown":
        spread = ""
    console.print(
        f"[{BRAND}]# Stats[/] {totals['runs']} run(s)  "
        f"steps={totals['steps_total']} (mean {totals['steps_mean']:.1f})  "
        f"cost={row_cost(totals)}{spread}"
    )
    if "total_tokens" in totals:
        console.print(
            f"  tokens={totals['all_total_tokens']} "
            f"(in {totals['all_input_tokens']}, out {totals['all_output_tokens']})  "
            f"duration={totals['duration_total']:.1f}s"
        )
    console.print(
        f"  window: {_stamp(totals['first_created_at'])} .. {_stamp(totals['last_created_at'])}"
    )
    console.print(f"  models: {_terminal(', '.join(totals['models'])) or '-'}")
    versions = ", ".join(f"v{key}={count}" for key, count in totals["format_versions"].items())
    console.print(f"  format versions: {_terminal(versions) or '-'}")
    if unreadable:
        console.print(f"  [red]unreadable:[/] {unreadable} (excluded from every number above)")
    if failed:
        console.print(f"  [yellow]--deep could not load:[/] {failed} run(s)")
    if group_by:
        console.print(_groups_table(groups, group_by))
    console.print(f"[{BRAND_DIM}]{STATS_SCOPE_NOTE}[/]")


def _groups_table(groups: list[dict], group_by: str) -> Table:
    deep = any("total_tokens" in row for row in groups)
    table = Table(title=f"[{BRAND}]By {_terminal(group_by)}[/]", border_style=BRAND_DIM)
    columns = ["Key", "Runs", "Steps", "Cost", "Mean cost"]
    if deep:
        columns += ["Tokens", "Duration"]
    for index, label in enumerate(columns):
        table.add_column(label, justify="left" if index == 0 else "right")
    for row in groups:
        cells = [
            _terminal(row["key"]),
            str(row["runs"]),
            str(row["steps_total"]),
            row_cost(row),
            "unknown" if row["cost_status"] == "unknown" else _cost_str(row["cost_mean"]),
        ]
        if deep:
            cells += [str(row.get("all_total_tokens", 0)), f"{row.get('duration_total', 0.0):.1f}s"]
        table.add_row(*cells)
    return table
