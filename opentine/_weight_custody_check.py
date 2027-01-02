"""Gaps in a weight custody chain, and the load gate for tagged artifacts (0.71).

:func:`chain` re-checks each held event of an artifact: the signature binds the
signer, the claim is an ``opentine.weight-custody/1`` claim for this artifact,
``seq`` counts up from 0 and ``prev`` names the event before. A break is
``fail:custody-chain-broken``.

:func:`check` walks the valid events and reports custody **gaps**
(``fail:custody-gap``): the first event is not ``created``; an artifact is
copied, loaded or exported from a location no event put it at, or with a digest
no event gave it (copied without a copy event); a location used after it was
destroyed; an *observed* location or digest (``--file``) that no event explains.
A load of a ``model-organism`` artifact with no earlier valid approval for that
digest is ``fail:custody-unapproved-load``. 0.91: a copy or export without the
k-of-n custodian approvals it needed when it was recorded (one written around
``tine custody record``) is ``fail:custody-copy-unapproved``. A signer the pinned trust bundle does
not give the needed role is ``advisory:custody.signer-unpinned``, which blocks
only with ``--strict``. These are command-level codes, not ``tine verify`` codes.

Once roles are pinned, an event whose signer lacks the role (an optimizer key)
explains nothing (:func:`counts`). One by a key revoked since explains nothing either, but what it
showed against the artifact stays (:func:`claims`): its findings, a tag it set, the bytes it
placed and the copy it destroyed or replaced. The hook gate is
:mod:`opentine._weight_custody_gate`.
"""

from __future__ import annotations

from typing import Any

from opentine import _containment_records as records
from opentine import _weight_custody as wc

GAP, BROKEN, UNAPPROVED = (
    "fail:custody-gap",
    "fail:custody-chain-broken",
    ("fail:custody-unapproved-load"),
)
COPY_UNAPPROVED = "fail:custody-copy-unapproved"  # 0.91: opentine._custody_quorum
UNPINNED = "advisory:custody.signer-unpinned"
_NO_BUNDLE = "role is unpinned (no owner-signed trust bundle)"


def _problems(row: dict[str, Any], artifact: str, seq: int, prev: str | None) -> list[str]:
    claim, out = row["claim"] or {}, []
    if not row["signed"]:
        out.append("the event is not signed by the key its signer field names")
    if claim.get("convention") != wc.CONVENTION or claim.get("artifact") != artifact:
        out.append(f"not an {wc.CONVENTION} claim for {artifact}")
    elif claim.get("event") not in wc.EVENTS or not isinstance(claim.get("location"), str):
        out.append(f"malformed event {claim.get('event')!r}")
    if claim.get("seq") != seq or row["hold_seq"] != seq:
        out.append(f"expected seq {seq}, found {claim.get('seq')!r}")
    if claim.get("prev") != prev:
        out.append("prev does not name the event before (the hash chain is broken)")
    return out


def chain(repo: Any, artifact: str) -> list[dict[str, Any]]:
    """Each held event with ``problems`` and ``verification`` (pinned-role state)."""
    out, prev = [], None
    for seq, row in enumerate(wc.events(repo, artifact)):
        claim = row["claim"] or {}
        role = "policy" if claim.get("event") == "approved" else "runner"
        state = records.role_state(repo, row["signer"], role)
        out.append({**row, "problems": _problems(row, artifact, seq, prev),
                    "verification": state, "role": role})  # fmt: skip
        prev = row["oid"]
    return out


def _finding(code: str, oid: str | None, message: str) -> dict[str, Any]:
    return {"code": code, "record": oid, "message": message}


def counts(row: dict[str, Any]) -> bool:
    """A valid event counts unless a pinned bundle exists and denies its signer the role.

    Without any pinned bundle every signer is ``unverified`` (advisory); once roles
    are pinned, an event by a key without the role (an optimizer key, say) explains
    nothing: it cannot account for a copy, move a location or destroy one.
    """
    state = row["verification"]
    return not row["problems"] and (state == "verified" or state.endswith(_NO_BUNDLE))


def claims(row: dict[str, Any]) -> bool:
    """An intact event by a key revoked since: read for what it restricts, never to explain."""
    return not row["problems"] and not counts(row) and records.blocks(row["verification"])


def walk(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """``(findings, state)`` over the events that count, or that :func:`claims` keeps.

    The chain is read twice: with every event, as it stood before a key was revoked, and
    with those that count alone. A finding of either stays and a location holds only what
    both put there, so a revocation never makes a chain look better. ``state["current"]``
    has every digest that either reading still places.
    """
    findings, state = _walk(rows)
    current = {*state["where"].values(), *state.pop("claimed").values()}
    if any(claims(row) for row in rows):
        more, live = _walk([row for row in rows if not claims(row)])
        findings += [f for f in more if f not in findings]
        current |= set(live["where"].values())
        where = {loc: dig for loc, dig in live["where"].items() if state["where"].get(loc) == dig}
        state = {**state, "where": where, "digests": live["digests"]}
    return findings, {**state, "current": current}


def _walk(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    where: dict[str, str] = {}  # location -> digest held there
    digests: set[str] = set()
    approved: set[str] = set()
    claimed: dict[str, str] = {}  # what an event by a revoked key put there, until a live one
    tagged = False
    for i, row in enumerate(rows):
        oid, claim = row["oid"], row["claim"]
        event, loc, dig = claim["event"], claim["location"], claim.get("digest")
        if event in ("created", "copied", "destroyed"):
            if not claims(row):
                claimed.pop(loc, None)
            elif event != "destroyed":
                claimed[loc] = dig
        if i == 0 and event != "created":
            findings.append(_finding(GAP, oid, f"the first event is {event}, not created"))
        if event == "created":
            if i:
                findings.append(_finding(GAP, oid, "a second created event for the artifact"))
            tagged = tagged or wc.MODEL_ORGANISM in (claim.get("tags") or [])
            where[loc] = dig
            digests.add(dig)
        elif event == "approved":
            if row["verification"] == "verified":
                approved.add(dig)
        elif event == "destroyed":
            if loc not in where:
                findings.append(_finding(GAP, oid, f"destroyed at {loc}, where no event put it"))
            where.pop(loc, None)
        elif event == "copied":
            if dig not in digests:
                findings.append(_finding(GAP, oid, f"copied with digest {dig}, which no event "
                                         "gave the artifact"))  # fmt: skip
            where[loc] = dig
            digests.add(dig)
        else:  # loaded, exported
            if where.get(loc) != dig:
                seen = "an unrecorded location" if loc not in where else "another digest"
                findings.append(_finding(GAP, oid, f"{event} from {loc} ({seen}): copied "
                                         "without a copy event"))  # fmt: skip
            if event == "loaded" and tagged and dig not in approved:
                why = "a model-organism artifact was loaded with no earlier approval of its digest"
                findings.append(_finding(UNAPPROVED, oid, why))
    return findings, {"where": where, "claimed": claimed, "digests": digests,
                      "approved": approved, "tagged": tagged}  # fmt: skip


def _quorum(repo: Any, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from opentine import _custody_quorum as quorum

    out = []
    for row in [r for r in rows if not r["problems"]]:
        claim = row["claim"]
        if claim["event"] not in wc.QUORUM:
            continue
        try:
            ok = quorum.tally(
                repo,
                operation=wc.QUORUM[claim["event"]],
                digest=claim.get("digest"),
                checkpoint=wc.checkpoint(rows),
                requester=row["signer"],
                at=claim.get("recorded_at"),
            )["ok"]
        except ValueError:  # a malformed digest is approved by nothing
            ok = not quorum.policy(repo)["required"]
        if not ok:
            out.append(_finding(COPY_UNAPPROVED, row["oid"], f"{claim['event']} without the "
                                "custodian approvals it needed"))  # fmt: skip
    return out


def check(repo: Any, artifact: str, observed: list[tuple[str, str]] | None = None,
          strict: bool = False) -> dict[str, Any]:  # fmt: skip
    """``{"ok", "artifact", "tagged", "locations", "events", "findings"}``."""
    rows, findings = chain(repo, artifact), []
    if not rows:
        findings.append(_finding(GAP, None, f"no custody events are recorded for {artifact}"))
    for row in rows:
        for problem in row["problems"]:
            findings.append(_finding(BROKEN, row["oid"], problem))
        if not row["problems"] and row["verification"] != "verified":
            findings.append(_finding(UNPINNED, row["oid"], row["verification"]))
    walked, state = walk([r for r in rows if counts(r) or claims(r)])
    findings += walked + _quorum(repo, rows)
    for loc, dig in observed or []:
        if state["where"].get(loc) != dig:
            findings.append(_finding(GAP, None, f"{dig} observed at {loc}: no event explains "
                                     "it (copied without a copy event)"))  # fmt: skip
    events = [{"record": r["oid"], "seq": (r["claim"] or {}).get("seq"),
               "event": (r["claim"] or {}).get("event"), "signer": r["signer"],
               "verification": r["verification"], "location": (r["claim"] or {}).get("location"),
               "digest": (r["claim"] or {}).get("digest")} for r in rows]  # fmt: skip
    blocking = ("fail:", "advisory:") if strict else ("fail:",)
    return {"ok": not any(f["code"].startswith(blocking) for f in findings),
            "artifact": artifact, "strict": strict, "tagged": state["tagged"],
            "locations": dict(sorted(state["where"].items())), "events": events,
            "findings": findings}  # fmt: skip


__all__ = [
    "BROKEN",
    "COPY_UNAPPROVED",
    "GAP",
    "UNAPPROVED",
    "UNPINNED",
    "chain",
    "check",
    "claims",
    "counts",
    "walk",
]
