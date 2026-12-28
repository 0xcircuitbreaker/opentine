"""What a fork keeps of its source run: the steps, the turns and the v3 provenance."""

from __future__ import annotations

from collections.abc import Set


def _causal_transcript(transcript: list[dict], retained: Set[str], fork_point: str) -> list[dict]:
    """Associate unscoped human turns with the next content-addressed event."""
    result: list[dict] = []
    pending: list[dict] = []
    scoped = False
    last_retained = False
    for item in transcript:
        # Loading tolerates non-dict items, so fork treats them as unscoped turns.
        step = item.get("step_id") if isinstance(item, dict) else None
        if not isinstance(step, str):
            pending.append(item)
            continue
        scoped = True
        last_retained = step in retained
        if last_retained:
            result.extend(pending)
            result.append(item)
        pending = []
        if step == fork_point:
            return result
    # Hand-authored/legacy transcripts without event IDs have no finer causal slice.
    if not scoped:
        return list(transcript)
    if pending and last_retained:
        result.extend(pending)
    return result


def retained_closure(run, fork_point: str) -> set[str]:
    """Step ids a fork from *fork_point* keeps: its ANCESTOR closure, causal edges included.

    Spelled once because more than one caller has to agree with ``fork`` exactly:
    ``tine replay --inspect`` previews this slice and ``tine replay --verify``
    states it as the expected result, and a preview computed a *second* way is a
    preview that can be wrong (it was: it listed the descendants instead).
    """
    causal = getattr(run, "_v3_causal_ids", {})
    retained: set[str] = set()
    pending = [fork_point]
    while pending:
        step_id_value = pending.pop()
        step = run.graph.steps.get(step_id_value)
        # A causal edge can name an event outside this run, and a ``.tine`` now
        # carries the edges too, so a hand-edited one can dangle: skip it rather
        # than crash the fork it was read for.
        if step_id_value in retained or step is None:
            continue
        retained.add(step_id_value)
        # ``step.causal_ids`` is the ``.tine`` carrier of the same edges the v3
        # map holds, so a repository run exported and reloaded forks identically.
        pending.extend([*step.parent_ids, *(causal.get(step_id_value) or step.causal_ids)])
    return retained


def fork_base(origin: dict) -> dict:
    """The v3 fork provenance a fork of the stored run payload *origin* carries."""
    source_manifests = origin.get("manifests") or {}
    keep = {"budget", "code", "environment", "pricing"}
    return {
        "manifests": {name: oid for name, oid in source_manifests.items() if name in keep},
        **({"session_id": origin["session_id"]} if "session_id" in origin else {}),
    }
