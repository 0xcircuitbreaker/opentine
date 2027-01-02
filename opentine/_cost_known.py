"""What a recorded cost does not cover, and the one way to say it.

A call nobody could price is recorded at $0 with ``billing.status: unknown``. Summed and
printed as ``$0.0000`` it reads as free. Every total now comes with how many of its model
calls are priced, and prints as ``unknown``, ``>= $1.23 (2 of 9 calls unpriced)``,
``<$0.0001`` or, when it really was free, ``$0.0000``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, NamedTuple

from opentine._graph_run import _step_cost_decimal
from opentine._local_providers import harness_run, unmetered_call
from opentine._pricing_record import CALL_KINDS, read_record, recorded_status
from opentine.billing._context import billing_context
from opentine.billing._price_notes import PROMISED

PRICED = "priced"
PARTIAL = "partial"
UNKNOWN = "unknown"
_STATES = {"complete": PRICED, "unmetered": PRICED, "partial": PARTIAL}


class StepFact(NamedTuple):
    """One step: a key its copies in a fork share, its cost, and how well it is priced."""

    key: str
    cost: Decimal
    state: str  #: "" for a step that is no model call
    late: bool  #: priced after the day until which the provider promised the price


def usd(cost: float | Decimal) -> str:
    if 0 < cost < 0.0001:
        return "<$0.0001"
    return f"${cost:.4f}" if cost < 0.01 else f"${cost:.3f}"


@dataclass(frozen=True)
class Known:
    """A cost, and how many of the calls behind it have a price."""

    cost: float = 0.0
    calls: int = 0
    unknown: int = 0
    partial: int = 0
    late: int = 0

    @property
    def status(self) -> str:
        if self.calls and self.unknown == self.calls and not self.cost:
            return "unknown"
        return "partial" if self.unknown or self.partial else "complete"

    def text(self) -> str:
        if self.status == "unknown":
            return "unknown"
        notes = []
        if self.unknown:
            notes.append(f"{self.unknown} of {self.calls} calls unpriced")
        if self.partial:
            notes.append(f"{self.partial} of {self.calls} calls partly priced")
        if self.late:
            notes.append(f"{self.late} of {self.calls} calls priced after the promised date")
        bound = ">= " if self.status == "partial" else ""
        return f"{bound}{usd(self.cost)}" + (f" ({'; '.join(notes)})" if notes else "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "cost_status": self.status,
            "calls": self.calls,
            "unknown_calls": self.unknown,
            "partial_calls": self.partial,
            "past_promise_calls": self.late,
        }


def _call_state(step: Any, harness: bool) -> str | None:
    """How *step* is priced; ``None`` for a call whose capture wrote no billing and no cost."""
    kind, provider, model, usage, _ = read_record(step)
    if kind == "subagent":
        return ""  # it rolls up the model calls beneath it
    if getattr(step, "billing", None):
        return _STATES.get(recorded_status(step) or "", UNKNOWN)
    if kind != "model" and not (kind in CALL_KINDS and usage and provider):
        return ""
    if step.cost or unmetered_call(provider, model, None, harness_capture=harness):
        return PRICED
    return None


def _late(step: Any) -> bool:
    billing = getattr(step, "billing", None)
    warnings = billing.get("warnings") if isinstance(billing, Mapping) else None
    return isinstance(warnings, (list, tuple)) and any(
        isinstance(item, str) and item.startswith(PROMISED) for item in warnings
    )


def step_facts(steps: Iterable[Any], *, harness: bool = False) -> list[StepFact]:
    """One fact per step. A CLI's own total, on its closing step, covers the calls before it."""
    states: list[str | None] = []
    seen = list(steps)
    for step in seen:
        state = _call_state(step, harness)
        if state == "" and step.cost and not getattr(step, "billing", None):
            if read_record(step)[0] in ("done", "error"):
                states = [PRICED if item is None else item for item in states]
        states.append(state)
    return [
        StepFact(
            f"{step.id}@{getattr(step, 'timestamp', 0)}",
            _step_cost_decimal(step),
            UNKNOWN if state is None else state,
            _late(step),
        )
        for step, state in zip(seen, states, strict=True)
    ]


def summarize(facts: Iterable[StepFact]) -> Known:
    """The facts as one total; a step that several runs share counts once."""
    once = {fact.key: fact for fact in facts}.values()
    states = [fact.state for fact in once if fact.state]
    with billing_context():
        total = float(sum((fact.cost for fact in once), Decimal("0")))
    return Known(
        total,
        len(states),
        states.count(UNKNOWN),
        states.count(PARTIAL),
        sum(1 for fact in once if fact.state and fact.late),
    )


def run_facts(run: Any) -> list[StepFact]:
    return step_facts(run.steps, harness=harness_run(run))


def run_known(run: Any) -> Known:
    return summarize(run_facts(run))


def _count(value: Any) -> int:
    try:
        return max(int(Decimal(str(value))), 0)
    except (ArithmeticError, InvalidOperation, ValueError):
        return 0


_INPUT = ("input", "cache_read", "cache_write")
_OUTPUT = ("output", "reasoning")


def _named(usage: Mapping[str, Any], names: tuple[str, ...]) -> int:
    prefixes = tuple(f"{name}_" for name in names)
    return sum(
        _count(value) for name, value in usage.items() if name in names or name.startswith(prefixes)
    )


def all_tokens(step: Any) -> tuple[int, int, int]:
    """Input, output and total tokens of *step*, image, audio and video tokens included.

    ``Run.cost_breakdown`` counts text tokens only, and signed cost statements are checked
    against it, so its sum never changes.
    """
    if read_record(step)[0] == "subagent":
        return 0, 0, 0
    fresh, answer = _named(step.usage, _INPUT), _named(step.usage, _OUTPUT)
    return fresh, answer, max(fresh + answer, _count(step.usage.get("total", 0)))


def run_tokens(run: Any) -> dict[str, int]:
    counts = [all_tokens(step) for step in run.steps]
    names = ("all_input_tokens", "all_output_tokens", "all_total_tokens")
    return {name: sum(count[index] for count in counts) for index, name in enumerate(names)}


__all__ = [
    "Known",
    "StepFact",
    "all_tokens",
    "run_facts",
    "run_known",
    "run_tokens",
    "step_facts",
    "summarize",
    "usd",
]
