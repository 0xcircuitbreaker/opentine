"""Where a loop stop survives its coord record (0.57).

``coord/loops/LOOP`` is an ordinary ref: anything that can write refs can
delete or rewrite it. So :func:`opentine.coord._loop_stop.stop` also adds a
``tine repo hold`` row ``{"oid": STOP_ATTESTATION, "target": "loop-stop:LOOP"}``.
The hold keeps the attestation from every delete, ``tine repo hold release``
refuses it (there is no un-stop), and the fence and ``promote`` read it when
the ref has no stop. An unreadable holds file counts as a stop (fail closed).
With no row for the loop (the holds file deleted or edited) a stored stop still
counts when it is this repository's: the ref's own log names it, or a pinned
``stopper`` key signed it (one revoked since as well). A stop that only arrived in a
bundle or a pack is another repository's, whose loops may have the same names.

A task id is also in the namespace of each loop its dotted prefixes name
(``opt.gen-3`` is in ``opt``), so a generation added without ``--loop`` is
fenced all the same.
"""

from __future__ import annotations

from typing import Any

from opentine.repository._holds import (
    LOOP_STOP,
    HoldError,
    hold_row,
    holds_path,
    read_holds,
)


def target(loop: str) -> str:
    return LOOP_STOP + loop


def record(repo: Any, loop: str, oid: str) -> None:
    hold_row(repo, oid, target(loop))


def _logged(repo: Any, loop: str) -> list[str]:
    """The first stop that ``coord/loops/LOOP`` held here, by the ref's own log."""
    from opentine.coord._loop_stop import PREFIX
    from opentine.repository._reflog import read_reflog

    for row in reversed(read_reflog(repo.path, PREFIX + loop)):  # oldest first
        try:
            value = repo.get(row["new"]).payload()["value"]
            if value["status"] == "stopped" and repo.has(value["stop"]):
                return [value["stop"]]
        except (OSError, ValueError, LookupError, TypeError, AttributeError):
            continue  # a deletion, or a version that is no longer stored
    return []


def _by_stoppers(repo: Any, loop: str) -> list[str]:
    """The stored stops of *loop* that a pinned ``stopper`` key signed, revoked since or not."""
    from opentine._key_roles import STOPPER
    from opentine._key_roles_pin import blocking
    from opentine.coord._loop_stop import CONVENTION, verify_stop
    from opentine.repository._stored_claims import stored

    keys = blocking(repo.path, STOPPER)
    if not keys:
        return []
    found = stored(repo, CONVENTION, lambda claim: claim.get("loop") == loop)
    return [oid for oid in found if verify_stop(repo, loop, oid, keys) == "verified"]


def held_stop(repo: Any, loop: str) -> dict[str, Any] | None:
    """The stop value a hold keeps for *loop* (``None`` when none does)."""
    try:
        rows = [r for r in read_holds(holds_path(repo)) if r["target"] == target(loop)]
    except HoldError as exc:
        return {"loop": loop, "status": "stopped", "stop": None, "signer": None,
                "source": "hold", "detail": str(exc)}  # fmt: skip
    # No row names the loop: none was stopped, or the file was deleted or edited.
    oids = [r["oid"] for r in rows] or _logged(repo, loop) or _by_stoppers(repo, loop)
    if not oids:
        return None
    oid = sorted(oids)[0]
    try:
        signer = repo.get(oid).payload().get("signer")
    except (OSError, ValueError, LookupError, AttributeError):  # unverified; still a stop
        signer = None
    return {"loop": loop, "status": "stopped", "stop": oid, "signer": signer, "source": "hold"}


def namespace(task: str) -> list[str]:
    """The loops whose namespace holds *task*: each proper dotted prefix."""
    parts = task.split(".")
    return [".".join(parts[:n]) for n in range(1, len(parts))]


__all__ = ["held_stop", "namespace", "record", "target"]
