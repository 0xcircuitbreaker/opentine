"""Whether one run continues another: what a fast-forward of a run ref means."""

from __future__ import annotations

from typing import Any

#: Runs a descent check may read before it gives up (and refuses).
MAX_DESCENT_STEPS = 2048


def descends(repo: Any, old: str, new: str, *, budget: int = MAX_DESCENT_STEPS) -> bool:
    """Whether run *new* continues run *old*: forked/resumed from it, or holds its tips.

    Bounded: a lineage longer than *budget* runs counts as not descending, so the
    check fails closed instead of walking an attacker-sized chain.
    """
    if old == new:
        return True
    try:
        old_payload = repo.get(old).payload()
    except (KeyError, ValueError):
        return False
    old_tips = set(old_payload.get("tips") or old_payload.get("events") or [])
    current: str | None = new
    seen: set[str] = set()
    while current and current not in seen and len(seen) < budget:
        seen.add(current)
        if current == old:
            return True
        try:
            envelope = repo.get(current)
        except (KeyError, ValueError):
            return False
        if envelope.object_type != "run":
            return False
        payload = envelope.payload()
        if old_tips and old_tips <= set(payload.get("events") or []):
            return True
        parent = payload.get("forked_from")
        current = parent if isinstance(parent, str) else None
    return False


__all__ = ["MAX_DESCENT_STEPS", "descends"]
