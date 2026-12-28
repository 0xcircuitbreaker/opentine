"""Incremental persistence for recorder-generated run snapshots."""

from __future__ import annotations

from typing import Any

from opentine.kernel import KernelError, ObjectEnvelope, validate_links
from opentine.repository._protected_refs import refuse_protected
from opentine.repository._refs import is_own
from opentine.repository._write_batch import flush

_MUTABLE_FIELDS = {"events", "finished_at", "roots", "status", "tips"}


def _validate_transition(
    repo: Any,
    previous: dict[str, Any],
    updated: dict[str, Any],
    envelope: ObjectEnvelope,
) -> None:
    validate_links(envelope)
    for field in set(previous) | set(updated):
        if field not in _MUTABLE_FIELDS and (
            field not in previous or field not in updated or previous[field] != updated[field]
        ):
            raise KernelError(f"recorder transition cannot change run field {field!r}")
    old_events = list(previous.get("events") or [])
    events = list(updated.get("events") or [])
    if events[: len(old_events)] != old_events:
        raise KernelError("recorder transition must append to the existing event sequence")
    positions = {oid: index for index, oid in enumerate(events)}
    roots = list(previous.get("roots") or [])
    tips = list(previous.get("tips") or [])
    for index, oid in enumerate(events[len(old_events) :], len(old_events)):
        event = repo.get(oid)
        payload = event.payload()
        if event.object_type != "event" or not isinstance(payload, dict):
            raise KernelError("recorder run entries must resolve to events")
        parents = list(payload.get("parent_ids") or [])
        causal = list(payload.get("causal_ids") or [])
        if any(link not in positions or positions[link] >= index for link in [*parents, *causal]):
            raise KernelError("recorder event dependencies must precede it in the run")
        if not parents:
            roots.append(oid)
        tips = [tip for tip in tips if tip not in parents]
        tips.append(oid)
    if updated.get("roots") != roots or updated.get("tips") != tips:
        raise KernelError("recorder transition has invalid roots or tips")
    if updated.get("status", "running") not in {"running", "paused", "completed", "failed"}:
        raise KernelError("recorder transition has an invalid status")


def advance_run(
    repo: Any,
    ref: str | None,
    current: str,
    previous: dict[str, Any],
    payload: dict[str, Any],
    log: bool = True,
) -> str:
    """Persist a deterministically updated run without rewalking prior events.

    With *ref* ``None`` the run is built off-ref: objects only, no ref moves.
    """
    if ref is not None:
        refuse_protected(ref)
    envelope = ObjectEnvelope.create("run", payload)
    _validate_transition(repo, previous, payload, envelope)
    if ref is None:
        return repo.put("run", payload)
    store = getattr(repo, "_store_envelope", None)
    update = getattr(repo, "_update_ref_validated", None)
    if callable(store) and callable(update):
        next_run = store(envelope)
        flush(repo)  # P2: a batched recording's pack is durable before the ref moves
        update(ref, next_run, envelope, expected_old=current, log=log)
        return next_run
    next_run = repo.put("run", payload)
    flush(repo)
    repo.update_ref(ref, next_run, expected_old=current)
    return next_run


def live_ref(repo: Any, name: str, run_id: str) -> str:
    """The ref a recorder resuming from *name* appends to: a ``runs/*`` ref never moves.

    Its run continues on ``heads/main`` when that holds it, as after a first import.
    """
    if not is_own(name):
        return name
    if repo.read_ref("heads/main") != run_id:
        raise ValueError(f"{name} names an imported run and never moves: pass ref=\"heads/NAME\" "
                         "for the ref that continues it")  # fmt: skip
    return "heads/main"


def place_ref(repo: Any, ref: str | None, run_id: str) -> None:
    """Point a new recording's *ref* at *run_id*; ``promotions/*``/``tags/*`` are refused."""
    if ref is None:  # an off-ref build: the caller publishes the finished run
        return
    refuse_protected(ref)
    repo.update_ref(ref, run_id, expected_old=repo.read_ref(ref))


def publish_run(repo: Any, ref: str, run_id: str) -> None:
    """Move *ref* to a finished *run_id* in one CAS, re-reading on a race.

    Concurrent publishers each land whole runs (SEC-1); none sees a partial tip.
    """
    refuse_protected(ref)
    flush(repo)
    repo.update_ref_rebase(ref, lambda _current: run_id)
