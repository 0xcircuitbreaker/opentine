"""Incident records: a signed ``discovered_at`` and the deadline clocks it starts (0.96).

``tine incident record`` signs an attestation whose claim follows
``opentine.incident/1``::

    {"convention": "opentine.incident/1", "incident", "revision", "discovered_at",
     "recorded_at", "severity", "categories", "summary", "evidence", "profiles",
     "amends", "previous_discovered_at", "reason"}

Revision 0 is the original (``amends`` and ``previous_discovered_at`` null).
``discovered_at`` is a UTC instant fixed by the signature: it can only change
through an amendment, a new signed revision naming the record it amends and
repeating that record's ``discovered_at``; both stay held, never released,
under ``incident:<id>:<revision>``. Deadlines always count from the earliest
``discovered_at`` any revision signed, so an amendment can shorten a clock but
never lengthen one, and they run under every profile and category any revision
named, so an amendment cannot drop a clock either.

:func:`chain` checks every held revision of an incident (signature, signer bound
to the signing key and pinned as a ``policy`` key, never an ``optimizer`` key,
contiguous revisions, each amendment repeating its predecessor) and fails closed:
one problem and no clock is reported as trustworthy. The record files nothing;
the clocks remind the people who must.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _incident_rules as rules
from opentine._signed_record import NAME

CONVENTION = "opentine.incident/1"
ROLE = "policy"
SEVERITIES = ("low", "medium", "high", "critical")
KEYS = ("convention", "incident", "revision", "discovered_at", "recorded_at", "severity",
        "categories", "summary", "evidence", "profiles", "amends", "previous_discovered_at",
        "reason")  # fmt: skip
MAX_SUMMARY = 4096


def utc(text: str, what: str) -> str:
    """*text* (an ISO 8601 instant with an offset) as ``YYYY-MM-DDTHH:MM:SSZ`` UTC."""
    from datetime import UTC, datetime

    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if when.tzinfo is not None:
            when = when.astimezone(UTC)
            return f"{when.year:04d}-" + when.strftime("%m-%dT%H:%M:%SZ")
    except (AttributeError, ValueError, OverflowError):
        raise ValueError(f"{what} {text!r} is not an ISO 8601 instant") from None
    raise ValueError(f"{what} {text!r} has no UTC offset; times are never local")


def well_formed(claim: Any) -> str | None:
    """Why *claim* is not an ``opentine.incident/1`` claim; ``None`` when it is."""
    if not isinstance(claim, dict) or tuple(sorted(claim)) != tuple(sorted(KEYS)):
        return "not an incident claim with the fixed keys"
    if claim["convention"] != CONVENTION or not NAME.fullmatch(str(claim["incident"])):
        return "wrong convention or incident id"
    rev = claim["revision"]
    if type(rev) is not int or not 0 <= rev < 1024:
        return "revision is not a small integer"
    found, recorded = rules.utc_ms(claim["discovered_at"]), rules.utc_ms(claim["recorded_at"])
    if found is None or recorded is None:
        return "discovered_at and recorded_at must be UTC instants (YYYY-MM-DDTHH:MM:SSZ)"
    if found > recorded:
        return "discovered_at is after the record was signed"
    if claim["severity"] not in SEVERITIES:
        return f"severity is one of {list(SEVERITIES)}"
    cats = claim["categories"]
    if (
        not isinstance(cats, list)
        or set(cats) - set(rules.CATEGORIES)
        or len(set(cats)) != len(cats)
    ):
        return f"categories come from {list(rules.CATEGORIES)}"
    lists = (claim["evidence"], claim["profiles"])
    if not all(isinstance(v, list) and all(isinstance(x, str) for x in v) for v in lists):
        return "evidence and profiles are lists of strings"
    if not isinstance(claim["summary"], str) or len(claim["summary"]) > MAX_SUMMARY:
        return "summary is a string of at most 4096 characters"
    first = (claim["amends"], claim["previous_discovered_at"], claim["reason"])
    if rev == 0 and first != (None, None, ""):
        return "revision 0 amends nothing"
    if rev and not (isinstance(first[0], str) and rules.utc_ms(first[1]) is not None
                    and isinstance(first[2], str) and first[2].strip()):  # fmt: skip
        return "an amendment names the record it amends, its discovered_at and a reason"
    return None


def make(incident: str, discovered_at: str, recorded_ms: int, *, severity: str,
         categories: list[str], summary: str, evidence: list[str], profiles: list[str],
         previous: dict[str, Any] | None = None, amends: str | None = None,
         reason: str = "") -> dict[str, Any]:  # fmt: skip
    for name in profiles:
        rules.load(name)  # an unknown profile is refused: clocks fail closed without rules
    claim = {"convention": CONVENTION, "incident": incident,
             "revision": 0 if previous is None else previous["revision"] + 1,
             "discovered_at": utc(discovered_at, "discovered_at"),
             "recorded_at": rules.rfc3339(recorded_ms), "severity": severity,
             "categories": sorted(set(categories)), "summary": summary,
             "evidence": sorted(set(evidence)), "profiles": sorted(set(profiles)),
             "amends": amends,
             "previous_discovered_at": None if previous is None else previous["discovered_at"],
             "reason": reason}  # fmt: skip
    problem = well_formed(claim)
    if problem:
        raise ValueError(f"incident {incident}: {problem}")
    return claim


def record(repo: Any, claim: dict[str, Any], key: Any) -> str:
    """Sign *claim* with *key* (a pinned policy key), store it and hold it for good."""
    from opentine._key_roles_pin import granting
    from opentine._signing_pins import key_fingerprint
    from opentine.graph import Run, StepKind
    from opentine.policies import PolicySet
    from opentine.repository._attest import attest
    from opentine.repository._holds import INCIDENT, hold_row

    signer = key_fingerprint(key.public_key().public_bytes_raw())
    keys, why = granting(Path(repo.path), ROLE)
    if signer not in keys:
        raise ValueError(f"{signer}: {why}; incident records are signed by a pinned policy key")
    for oid in claim["evidence"]:
        repo.get(oid)  # linked evidence must exist here (KeyError otherwise)
    run = Run(id=f"incident-{claim['incident']}", model_info="opentine/incident",
              user_prompt=f"incident {claim['incident']}",
              policies=PolicySet().to_dict())  # fmt: skip
    run.add_step(StepKind.done, {"text": f"revision {claim['revision']}"})
    target = repo.put_run(run).run_id
    oid = attest(repo, target, claim, signer=signer, key=key, algorithm="ed25519",
                 evidence_ids=list(claim["evidence"]))  # fmt: skip
    hold_row(repo, oid, f"{INCIDENT}{claim['incident']}:{claim['revision']}")
    return oid


def held(repo: Any) -> dict[str, list[str]]:
    """``{incident: [attestation oid, ...]}`` for every held incident record."""
    from opentine.repository._holds import INCIDENT, holds_path, read_holds

    out: dict[str, set[str]] = {}
    for row in read_holds(holds_path(repo)):
        if row["target"].startswith(INCIDENT):
            name = row["target"][len(INCIDENT) :].rsplit(":", 1)[0]
            out.setdefault(name, set()).add(row["oid"])
    return {k: sorted(v) for k, v in sorted(out.items())}


def _signed(repo: Any, oid: str) -> tuple[dict[str, Any] | None, str | None]:
    from opentine._key_roles_pin import granting
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    try:
        payload = repo.get(oid).payload()
    except Exception:  # noqa: BLE001 - an unreadable record is a problem, not a crash
        return None, f"{oid}: the record cannot be read"
    claim = payload.get("claim") if isinstance(payload, dict) else None
    problem = well_formed(claim)
    if problem:
        return None, f"{oid}: {problem}"
    result = verify_attestation(payload, trust_embedded=True)
    if not result.ok or result.algorithm != "ed25519":
        return None, f"{oid}: signature {result.state}"
    if used_key_fingerprint(payload.get("signature")) != payload.get("signer"):
        return None, f"{oid}: the signer field does not name the key that signed"
    keys, why = granting(Path(repo.path), ROLE)
    return (claim, None) if payload.get("signer") in keys else (None, f"{oid}: {why}")


def chain(repo: Any, incident: str) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    """The verified revisions of *incident*, in order, and every problem found."""
    oids = held(repo).get(incident, [])
    problems = [] if oids else [f"no incident record {incident!r} is held here"]
    revs: dict[int, list[tuple[str, dict[str, Any]]]] = {}
    for oid in oids:
        claim, problem = _signed(repo, oid)
        if problem:
            problems.append(problem)
        elif claim["incident"] != incident:
            problems.append(f"{oid}: held as {incident} but names {claim['incident']}")
        else:
            revs.setdefault(claim["revision"], []).append((oid, claim))
    ordered = []
    for n in range(len(revs)):
        if len(revs.get(n, [])) != 1:
            problems.append(f"revision {n}: {len(revs.get(n, []))} signed records (needs one)")
            break
        oid, claim = revs[n][0]
        prior = ordered[-1] if n else None
        if prior and (claim["amends"], claim["previous_discovered_at"]) != (
            prior[0],
            prior[1]["discovered_at"],
        ):
            problems.append(f"revision {n}: does not amend revision {n - 1} as signed")
        ordered.append((oid, claim))
    if set(revs) != set(range(len(revs))):
        problems.append(f"revisions are not contiguous: {sorted(revs)}")
    return ordered, problems


def status(repo: Any, incident: str, now_ms: int) -> dict[str, Any]:
    """The incident's history, its clocks under each named profile, and any problem."""
    ordered, problems = chain(repo, incident)
    latest = ordered[-1][1] if ordered else None
    clocks: list[dict[str, Any]] = []
    earliest = None
    if latest is not None:
        earliest = min(rules.utc_ms(c["discovered_at"]) for _, c in ordered)
        try:
            names = sorted({n for _, c in ordered for n in c["profiles"]})
            profiles = {name: rules.load(name) for name in names}
        except rules.RulesError as exc:
            problems.append(str(exc))  # a missing rules file fails closed
            profiles = {}
        cats = sorted({x for _, c in ordered for x in c["categories"]})
        clocks = rules.clocks(earliest, cats, profiles, now_ms)  # every revision's, never fewer
    return {"incident": incident, "ok": not problems, "problems": problems,
            "clocks_from": None if earliest is None else rules.rfc3339(earliest),
            "now": rules.rfc3339(now_ms), "files_nothing": True,
            "revisions": [{"record": oid, **claim} for oid, claim in ordered],
            "clocks": clocks if not problems else []}  # fmt: skip


__all__ = ["CONVENTION", "KEYS", "ROLE", "SEVERITIES", "chain", "held", "make", "record",
           "status", "utc", "well_formed"]  # fmt: skip
