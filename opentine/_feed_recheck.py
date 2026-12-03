"""Re-deriving what a subscription cache claims before the hub or an export uses it (0.99).

``.tine/feed-subs/`` is an unsigned cache: anything that can write the store
can edit a verdict's status there. So the hub index and the HF/EEE exports
never take ``federated`` from the cache alone. :func:`federated` re-opens the
snapshot the node accepted, checks it is the checkpoint the cache names, and
re-runs the verdict and witness checks under the node's *current* trust
bundle. A verdict appears only when both the cache and this recheck say
``federated``; a missing or unreadable snapshot lists nothing (fail closed).
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from opentine import _feed_check, _feed_trust
from opentine._feed import FeedError


def federated(store: Path, state: dict[str, Any]) -> set[str]:
    """The verdict ids of *state* that still federate from its stored snapshot."""
    from opentine._feed_subscribe import snapshot_path

    try:
        origin, vkey = state["origin"], state["vkey"]
        quorum = int(state.get("quorum", 1))
        vkeys = [v for v in state.get("witness_vkeys", []) if isinstance(v, str)]
        if not isinstance(origin, str) or not isinstance(vkey, str) or quorum < 0:
            return set()
        data = _feed_check.parse(snapshot_path(store, origin).read_bytes())
        if data["origin"] != origin or data["vkey"] != vkey:
            return set()
        opened = _feed_check.open_snapshot(data, vkey)
        if opened["size"] != state.get("size") or base64.b64encode(opened["root"]).decode(
            "ascii"
        ) != state.get("root"):
            return set()
    except (OSError, KeyError, TypeError, ValueError, FeedError):
        return set()
    accepted, _ = _feed_trust.witnesses(store, vkeys)
    counted, _ = _feed_trust.count(opened["note"], accepted)
    if len(counted) < quorum:
        return set()
    keys, why = _feed_trust.verdict_keys(store)
    out = set()
    for oid in opened["entries"]:
        try:
            payload = _feed_check.entry_payload(opened, oid)
        except FeedError:
            continue
        if _feed_trust.check_verdict(payload, keys, why)[0] == "trusted":
            out.add(oid)
    return out


__all__ = ["federated"]
