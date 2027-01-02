"""Notes importers leave on a run: warnings on its first event, copied context."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from opentine.trace._import_helpers import note_import_warning
from opentine.trace.schema import TraceEvent


def with_warnings(events: list[TraceEvent], warnings: Iterable[str]) -> list[TraceEvent]:
    """*events* with every warning added to the first one."""
    warnings = list(warnings)
    if not warnings or not events:
        return events
    attributes: dict[str, Any] = dict(events[0].attributes or {})
    for warning in warnings:
        note_import_warning(attributes, warning)
    return [replace(events[0], attributes=attributes), *events[1:]]


def untiered(calls: int) -> list[str]:
    """The warning for Codex calls whose service tier the source does not name."""
    if not calls:
        return []
    return [f"{calls} Codex call(s) state no service tier; priced at the standard rate"]


def as_context(event: TraceEvent, mark: str) -> TraceEvent:
    """A model call copied from another session: its words, without its usage."""
    return replace(
        event,
        kind="human",
        model="",
        provider="",
        usage={},
        inputs={"role": "assistant", **event.outputs},
        outputs={},
        attributes={**event.attributes, mark: True},
    )


__all__ = ["as_context", "untiered", "with_warnings"]
