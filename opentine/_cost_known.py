"""What a recorded cost does not cover, and the one way to say it.

A call nobody could price is recorded at $0 with ``billing.status: unknown``. Summed and
printed as ``$0.0000`` it reads as free. Every total now comes with how many of its model
calls are priced, and prints as ``unknown``, ``>= $1.23 (2 of 9 calls unpriced)``,
``<$0.0001`` or, when it really was free, ``$0.0000``.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, NamedTuple

from opentine._graph_run import _step_cost_decimal
from opentine._local_providers import harness_run, unmetered_call
from opentine._pricing_record import CALL_KINDS, read_record, recorded_status
from opentine.billing._context import billing_context
from opentine.billing._price_notes import PROMISED
from opentine.trace._import_notes import LeftOut, missing_calls, read_left_out
from opentine.trace._transcript_claude_lines import FORMAT as CLAUDE_CODE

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
    session: str = ""  #: the imported session it is a call of, if that is known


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
    facts = []
    for step, state in zip(seen, states, strict=True):
        key, session = _identity(step)
        priced = UNKNOWN if state is None else state
        facts.append(StepFact(key, _step_cost_decimal(step), priced, _late(step), session))
    return facts


def _identity(step: Any) -> tuple[str, str]:
    """``(key, session)`` of *step*.

    Claude Code names each response, so two imports of one session share the key even
    where the steps before it, and so the step's id, differ.
    """
    when, attributes = getattr(step, "timestamp", 0), getattr(step, "attributes", None)
    session, span = getattr(step, "trace_id", None), getattr(step, "span_id", None)
    known = isinstance(attributes, Mapping) and attributes.get("source") == CLAUDE_CODE
    if known and isinstance(session, str) and isinstance(span, str) and session and span:
        return f"{session}/{span}@{when}", session
    return f"{step.id}@{when}", ""


def sum_exact(facts: Iterable[StepFact]) -> Decimal:
    with billing_context():
        return sum((fact.cost for fact in facts), Decimal("0"))


def summarize(facts: Iterable[StepFact], left_out: Iterable[LeftOut] = ()) -> Known:
    """The facts as one total; a step that several runs share counts once.

    Of two copies the later one counts, unless only the earlier one has a price. Calls
    that an import left out (*left_out*) and no fact is about are unpriced calls.
    """
    once: dict[str, StepFact] = {}
    for fact in facts:
        if fact.state != UNKNOWN or once.get(fact.key, fact).state == UNKNOWN:
            once[fact.key] = fact
    counted = [fact for fact in once.values() if fact.state]
    missing = missing_calls(left_out, Counter(fact.session for fact in counted if fact.session))
    states = [fact.state for fact in counted]
    return Known(
        float(sum_exact(once.values())),
        len(states) + missing,
        states.count(UNKNOWN) + missing,
        states.count(PARTIAL),
        sum(1 for fact in counted if fact.late),
    )


def run_facts(run: Any) -> list[StepFact]:
    return step_facts(run.steps, harness=harness_run(run))


def run_left_out(run: Any) -> list[LeftOut]:
    note = read_left_out(run.metadata)
    return [note] if note else []


def run_known(run: Any) -> Known:
    return summarize(run_facts(run), run_left_out(run))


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
    "run_left_out",
    "run_tokens",
    "step_facts",
    "sum_exact",
    "summarize",
    "usd",
]
