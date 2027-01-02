"""Notes importers leave on a run: warnings, calls left out, copied context."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any, NamedTuple

from opentine.trace._import_helpers import IMPORT_WARNINGS, note_import_warning
from opentine.trace.schema import TraceEvent

#: What an import left out of a session: on the first event while it is being imported,
#: then in the run's metadata, never in a stored event. The count changes as a session
#: grows, and an event's id covers all it holds, so the same steps would get new ids.
LEFT_OUT = "opentine.import_left_out"
_MAX_CALLS = 1_000_000_000


class LeftOut(NamedTuple):
    """Model calls of *session* that one run does not hold (:mod:`opentine._cost_known`)."""

    session: str
    calls: int
    of: int  #: all the calls that import found in the session, held and left out


def _count(value: Any) -> int:
    return value if type(value) is int and 0 < value <= _MAX_CALLS else 0


def read_left_out(metadata: Any) -> LeftOut | None:
    """The calls a run's import left out, or ``None`` for none or any other value."""
    note = metadata.get(LEFT_OUT) if isinstance(metadata, Mapping) else None
    if not isinstance(note, Mapping) or not (calls := _count(note.get("calls"))):
        return None
    session = note.get("trace_id")
    name = session if isinstance(session, str) else ""
    return LeftOut(name, calls, max(calls, _count(note.get("of"))))


def missing_calls(notes: Iterable[LeftOut], held: Mapping[str, int]) -> int:
    """The calls no run holds, when the runs hold *held* calls of each session.

    What one run left out another can hold: a plain import beside a ``--fleet`` of the
    same session, or an import made before the session grew.
    """
    most: dict[str, tuple[int, int]] = {}
    for note in notes:
        calls, of = most.get(note.session, (0, 0))
        most[note.session] = max(calls, note.calls), max(of, note.of)
    return sum(
        min(calls, max(0, of - held.get(session, 0))) for session, (calls, of) in most.items()
    )


def _noted(attributes: Any) -> tuple[int, list[str]] | None:
    """``(calls, warnings)`` of a note; a source file can hold a note of any shape."""
    note = attributes.get(LEFT_OUT) if isinstance(attributes, Mapping) else None
    if not isinstance(note, Mapping):
        return None
    warnings = note.get("warnings")
    said = warnings if isinstance(warnings, list) else []
    return _count(note.get("calls")), [item for item in said if isinstance(item, str)]


def note_left_out(attributes: dict[str, Any], calls: int, warning: str) -> None:
    """Add *calls* left out, and the *warning* that says so, to an event's attributes."""
    note_import_warning(attributes, warning)
    before, warnings = _noted(attributes) or (0, [])
    attributes[LEFT_OUT] = {
        "calls": min(before + calls, _MAX_CALLS),
        "warnings": [*warnings, warning],
    }


def lift_left_out(events: list[TraceEvent]) -> tuple[list[TraceEvent], dict[str, Any] | None]:
    """*events* as they are stored, and the note on what was left out for the run's metadata."""
    note = _noted(events[0].attributes) if events else None
    if note is None:
        return events, None
    calls, warnings = note
    attributes = {key: value for key, value in events[0].attributes.items() if key != LEFT_OUT}
    noted = attributes.pop(IMPORT_WARNINGS, None)
    kept = [item for item in noted if item not in warnings] if isinstance(noted, list) else []
    if kept:
        attributes[IMPORT_WARNINGS] = kept
    held = sum(item.kind == "model" for item in events)
    lifted = {
        "calls": calls,
        "warnings": warnings,
        "trace_id": str(events[0].trace_id),
        "of": held + calls,
    }
    return [replace(events[0], attributes=attributes), *events[1:]], lifted


def all_warnings(events: Iterable[Any]) -> list[str]:
    """Every import warning on *events*, each once, in order."""
    found: dict[str, None] = {}
    for item in events:
        noted = (item.attributes or {}).get(IMPORT_WARNINGS)
        if isinstance(noted, (list, tuple)):
            found.update(dict.fromkeys(item for item in noted if isinstance(item, str)))
    return list(found)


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


__all__ = [
    "LEFT_OUT",
    "LeftOut",
    "all_warnings",
    "as_context",
    "lift_left_out",
    "missing_calls",
    "note_left_out",
    "read_left_out",
    "untiered",
    "with_warnings",
]
