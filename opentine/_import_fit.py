"""Keep an imported session inside what one run can hold.

A run holds at most ``MAX_RECORDED_EVENTS`` events, and a Claude Code session with many
subagents has more. The session's own events are always kept. Each subagent is then added
whole while it fits, the one that started first going first, so one that starts later
takes no earlier one's place when a growing session is imported again. The rest are
counted, with their calls and tokens, in a note the run's metadata keeps, and a cost shown
for the run counts their calls as unpriced. ``tine import --fleet`` gives each subagent a
run of its own, so there only a subagent that is too large by itself is left out.
"""

from __future__ import annotations

from dataclasses import replace
from heapq import heapify, heappop, heappush
from typing import Any

from opentine._import_fleet import owner_of, spawner_of, split
from opentine.trace import recorder
from opentine.trace._import_notes import note_left_out
from opentine.trace.schema import TraceEvent


def fit_run(events: list[TraceEvent], *, fleet: bool = False) -> list[TraceEvent]:
    """*events*, without the subagents that do not fit into the run (or fleet)."""
    limit = recorder.MAX_RECORDED_EVENTS
    main, groups = split(events)
    if len(events) <= limit or not groups or len(main) > limit:
        return events  # a session too long by itself is refused by the recorder
    if fleet:
        kept = {agent for agent, group in groups.items() if len(group) <= limit}
    else:
        kept = _fitting(groups, limit - len(main))
    lost = [item for agent in groups if agent not in kept for item in groups[agent]]
    if not lost:
        return events
    held = {id(item) for item in lost}
    left = [item for item in events if id(item) not in held]
    first = left[0]
    attributes = dict(first.attributes or {})
    calls = sum(item.kind == "model" for item in lost)
    note_left_out(attributes, calls, _words(len(groups) - len(kept), lost, limit, fleet))
    return [replace(first, attributes=attributes), *left[1:]]


def _started(group: list[TraceEvent]) -> float:
    return min((item.timestamp for item in group if item.kind != "subagent"), default=0.0)


def _fitting(groups: dict[str, list[TraceEvent]], room: int) -> set[str]:
    """The subagents that fit into *room* events, none without the one that spawned it."""
    kept: set[str] = set()
    waiting: dict[str, list[tuple[float, int, str]]] = {}
    ready: list[tuple[float, int, str]] = []
    for index, (agent, group) in enumerate(groups.items()):
        owner = owner_of(spawner_of(group))
        entry = (_started(group), index, agent)
        (waiting.setdefault(owner, []) if owner else ready).append(entry)
    heapify(ready)
    while ready:
        agent = heappop(ready)[2]
        if len(groups[agent]) <= room:
            kept.add(agent)
            room -= len(groups[agent])
            for entry in waiting.pop(agent, ()):
                heappush(ready, entry)
    return kept


def _words(agents: int, lost: list[Any], limit: int, fleet: bool) -> str:
    calls = [item for item in lost if item.kind == "model"]
    tokens = sum(
        count
        for item in calls
        for name, count in item.usage.items()
        if name != "total" and not name.startswith("requests:")
    )
    advice = "" if fleet else "; --repo PATH --fleet gives each subagent that fits a run of its own"
    return (
        f"{agents} subagent(s) not imported, with {len(calls)} model call(s) and {tokens} "
        f"token(s): a run holds at most {limit} events{advice}"
    )


__all__ = ["fit_run"]
