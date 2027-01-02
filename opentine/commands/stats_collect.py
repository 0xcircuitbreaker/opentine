"""The facts ``tine stats`` reads from a v3 repository's stored objects."""

from __future__ import annotations

import json
from decimal import Decimal
from types import SimpleNamespace
from typing import Any

from opentine._cost_known import StepFact, step_facts
from opentine.repository._annotations import annotation_ref
from opentine.trace._import_notes import LeftOut, read_left_out


def number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _harness(repo, payload: dict[str, Any]) -> bool:
    """Whether ``tine run --harness`` recorded this run (:func:`harness_run`)."""
    manifests = payload.get("manifests")
    oid = manifests.get("run") if isinstance(manifests, dict) else None
    try:
        manifest = json.loads(repo.get(oid).body) if isinstance(oid, str) else None
    except Exception:
        return False
    return isinstance(manifest, dict) and manifest.get("kind") == "external-harness"


def _facts(
    listed: list[str], events: dict[str, dict[str, Any]], costs: dict[str, float], harness: bool
) -> list[StepFact]:
    steps = [
        SimpleNamespace(
            id=oid,
            kind=str(events[oid].get("kind") or "model"),
            provider=events[oid].get("provider"),
            model=events[oid].get("model"),
            usage=_mapping(events[oid].get("usage")),
            billing=_mapping(events[oid].get("billing")),
            cost=costs[oid],
            attributes=events[oid].get("attributes"),
            trace_id=events[oid].get("trace_id"),
            span_id=events[oid].get("span_id"),
            timestamp=events[oid].get("time_unix"),
        )
        for oid in listed
        if oid in costs
    ]
    facts = step_facts(steps, harness=harness)
    return [
        fact._replace(cost=Decimal(str(step.cost))) for step, fact in zip(steps, facts, strict=True)
    ]


def _left_out(repo, run_id: str) -> list[LeftOut]:
    """What the run's import left out, from its annotation."""
    try:
        head = repo.read_ref(annotation_ref(run_id))
        value = _mapping(repo.get(head).payload()).get("value") if head else None
    except Exception:
        return []  # damaged: counted under ``unreadable`` by fsck, never fatal here
    note = read_left_out(_mapping(value).get("metadata"))
    return [note] if note else []


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def collect(repo) -> dict[str, Any]:
    """Ground facts for every object: per-run rows plus store-wide counts."""
    from opentine.repository._du import object_sizes
    from opentine.repository._link_cache import read_order
    from opentine.repository._live_runs import live_runs

    counted = set(live_runs(repo))
    sizes = object_sizes(repo)
    events: dict[str, dict[str, Any]] = {}
    run_payloads: dict[str, dict[str, Any]] = {}
    unreadable = 0
    for oid in read_order(repo, (o for o in sizes if o.startswith(("run:", "event:")))):
        kind = oid.split(":", 1)[0]
        try:
            payload = repo.get(oid).payload()
        except Exception:
            unreadable += 1
            continue
        (run_payloads if kind == "run" else events)[oid] = payload
    runs = []
    for oid, payload in sorted(run_payloads.items()):
        if oid not in counted:
            continue
        listed = [item for item in payload.get("events") or [] if isinstance(item, str)]
        costs = {i: number(events[i].get("cost")) for i in listed if i in events}
        runs.append(
            {
                "run": oid,
                "model": str(payload.get("model") or "(none)"),
                "status": str(payload.get("status") or "(none)"),
                "created_at": payload.get("created_at"),
                "events": len(listed),
                "cost": sum(costs[item] for item in listed if item in costs),
                "left_out": _left_out(repo, oid),
                "facts": _facts(listed, events, costs, _harness(repo, payload)),
            }
        )
    blobs = [oid for oid in sizes if oid.startswith("blob:")]
    return {
        "runs": runs,
        "objects": len(sizes),
        "events": len(events),
        "blobs": len(blobs),
        "blob_bytes": sum(sizes[oid][0] for oid in blobs),
        "bytes": sum(value[0] for value in sizes.values()),
        "stored_bytes": sum(value[1] for value in sizes.values()),
        "unreadable": unreadable,
    }


__all__ = ["collect", "number"]
