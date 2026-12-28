"""What a run was made from: the runs before it, and the steps copied into it.

A fork names one run in ``forked_from``, a merge two in ``parents``, and a cherry-pick
leaves the source event's id in ``picked_from``. :mod:`opentine._experimental` asks
every one of them whether it is an experiment, because the new run keeps their steps.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

MAX_ANCESTORS = 2048
_UNREADABLE = (OSError, ValueError, LookupError)


@dataclass
class Lineage:
    """``runs``: the run and its ancestors, ``{id: payload}``, nearest first."""

    runs: dict[str, dict[str, Any]] = field(default_factory=dict)
    events: set[str] = field(default_factory=set)  # the run's own, and all that lead to a pick
    picked: set[str] = field(default_factory=set)  # the events that were copied in


def payload_of(repo: Any, oid: Any) -> dict[str, Any]:
    """The payload of *oid*; empty when it was never fetched, which says nothing."""
    try:
        found = repo.get(oid).payload()
    except _UNREADABLE:
        return {}
    return found if isinstance(found, dict) else {}


def lineage(repo: Any, run: str) -> Lineage:
    out = Lineage()
    queue = [run]
    for oid in queue:  # grows as it is walked: breadth first
        if not isinstance(oid, str) or oid in out.runs or len(out.runs) >= MAX_ANCESTORS:
            continue
        if payload := payload_of(repo, oid):
            out.runs[oid] = payload
            parents = payload.get("parents")
            queue.append(payload.get("forked_from"))
            queue += parents if isinstance(parents, list) else []
    _events(repo, out, list(out.runs.get(run, {}).get("events") or []))
    return out


def _events(repo: Any, out: Lineage, queue: list[Any]) -> None:
    """The run's events, each source of a pick and the steps that source followed."""
    out.events.update(event for event in queue if isinstance(event, str))
    own = len(queue)
    for at, event in enumerate(queue):
        payload = payload_of(repo, event)
        source = payload.get("picked_from")
        if isinstance(source, str):
            out.picked.add(source)
        for link in (source, *((payload.get("parent_ids") or []) if at >= own else ())):
            if isinstance(link, str) and link not in out.events:
                out.events.add(link)
                queue.append(link)


def holders(repo: Any, events: set[str]) -> dict[str, list[str]]:
    """``{event: the stored runs that hold it}`` of picked *events*."""
    if not events:
        return {}
    from opentine.repository import _link_cache

    cache = _link_cache.load(repo)
    runs = [(oid, cache.events(oid)) for oid in sorted(cache.stored) if oid.startswith("run:")]
    return {event: [oid for oid, held in runs if _link_cache.pack(event) in held]
            for event in sorted(events) if event.startswith("event:")}  # fmt: skip


def metadata_versions(repo: Any, run: str) -> Iterator[dict[str, Any]]:
    """The run's metadata as every version of its annotation gives it, newest first."""
    from opentine.repository._annotations import _resolved_head

    try:
        oid, seen = _resolved_head(repo, run)[0], set()
    except _UNREADABLE:
        return
    while isinstance(oid, str) and oid not in seen:
        seen.add(oid)
        payload = payload_of(repo, oid)
        if payload.get("target_id") != run:
            return
        value = payload.get("value")
        metadata = value.get("metadata") if isinstance(value, dict) else None
        if isinstance(metadata, dict):
            yield metadata
        oid = payload.get("previous_id")


__all__ = ["MAX_ANCESTORS", "Lineage", "holders", "lineage", "metadata_versions", "payload_of"]
