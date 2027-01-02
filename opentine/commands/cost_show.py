"""What ``tine cost`` and ``tine pricing reprice`` print for one run."""

from __future__ import annotations

from datetime import date
from typing import Any

from rich.table import Table

from opentine._cost_known import Known, run_facts, run_known, run_left_out, run_tokens, summarize
from opentine.billing import CatalogError, load_catalogs
from opentine.commands.common import BRAND, BRAND_DIM, _cost_str, _terminal, console
from opentine.commands.render import _budget_str
from opentine.core import Run, short_id


def prices_checked(run: Run) -> dict[str, str | None]:
    """For each price card the run was billed by, the day that price was last read.

    Cards the current catalog does not hold (a caller's own rates, a withdrawn card) are
    left out: nothing says when those were read.
    """
    used = {(step.billing or {}).get("rate_card_id") for step in run.steps}
    if not any(isinstance(item, str) for item in used):
        return {}
    try:
        cards = {card.id: card.verified_at for card in load_catalogs().cards if card.id in used}
    except CatalogError:
        return {}  # a broken local catalog must not hide what the run recorded
    return {name: day.isoformat() if day else None for name, day in sorted(cards.items())}


def _print_checked(run: Run) -> None:
    days = sorted({date.fromisoformat(day) for day in prices_checked(run).values() if day})
    if days:
        span = str(days[0]) if days[0] == days[-1] else f"{days[0]} to {days[-1]}"
        console.print(f"[{BRAND_DIM}]Prices last checked:[/] {span}")


def print_cost(run: Run) -> None:
    breakdown, tokens = run.cost_breakdown(), run_tokens(run)
    left_out = sum(note.calls for note in run_left_out(run))
    bound = ">= " if left_out else ""
    facts = list(zip(run.steps, run_facts(run), strict=True))
    console.print(
        f"[{BRAND}]# Cost[/] {_terminal(short_id(run.id))} "
        f"total={run_known(run).text()} "
        f"tokens={bound}{tokens['all_total_tokens']} "
        f"(in {tokens['all_input_tokens']} / out {tokens['all_output_tokens']})"
    )
    groups = (
        ("By model", breakdown.by_model, lambda step: step.model_info),
        ("By step kind", breakdown.by_kind, lambda step: step.kind.value),
    )
    for title, values, key in groups:
        if not values:
            continue
        table = Table(title=title, border_style=BRAND_DIM)
        table.add_column(title.removeprefix("By ").title())
        table.add_column("Cost", justify="right")
        for name, _ in sorted(values.items(), key=lambda item: item[1], reverse=True):
            known = summarize(fact for step, fact in facts if key(step) == name)
            table.add_row(_terminal(name or "-"), known.text())
        if left_out:
            table.add_row("(not imported)", f"unknown ({left_out} calls)")
        console.print(table)
    if run.budget():
        console.print(f"[{BRAND_DIM}]Budget:[/] {_budget_str(run.budget())}")
    _print_checked(run)


def _repriced(pricing: Any) -> Known:
    counts = pricing.status_counts
    calls, partial = sum(counts.values()), counts.get("partial", 0)
    return Known(pricing.total_cost, calls, pricing.unknown_steps, partial)


def print_price(run: Run, pricing: Any) -> None:
    console.print(
        f"[{BRAND}]# Price[/] {_terminal(short_id(run.id))} "
        f"total={_repriced(pricing).text()} "
        f"priced={pricing.priced_steps} unknown={pricing.unknown_steps} "
        f"[{BRAND_DIM}]at[/] {_terminal(pricing.effective_at)}"
    )
    if pricing.by_model:
        table = Table(title="By model (post-hoc)", border_style=BRAND_DIM)
        table.add_column("Model")
        table.add_column("Cost", justify="right")
        for name, cost in sorted(pricing.by_model.items(), key=lambda item: item[1], reverse=True):
            table.add_row(_terminal(name or "-"), _cost_str(cost))
        console.print(table)
    if pricing.unknown_models:
        console.print(
            f"[yellow]Unpriced:[/] {_terminal(', '.join(pricing.unknown_models))} "
            f"[{BRAND_DIM}](no rate card; unknown, not free)[/]"
        )
    console.print(f"[{BRAND_DIM}]Catalog:[/] {_terminal(pricing.catalog_id)}")
