"""Signed safety cases and their offline verification (0.96).

``tine safety case create --file CASE.json --key-file KEY`` signs an **attestation** (the
existing object kind) whose claim is::

    {"convention": "opentine.safety-case/1", "case": DOCUMENT,
     "digest": "sha256:...", "signer": FPR, "at": RFC3339}

held under ``governance:case:`` (never released); the document is described in
:mod:`opentine._case_graph`. Its signer must be a pinned ``policy`` key that is
not an ``optimizer`` key.

``tine safety case verify CASE --now TIME`` re-checks, offline: the record's signature
and signer, the digest, the document's structure, every evidence leaf (its
record verifies, is signed by the key it names, that key holds a pinned role
that is not ``optimizer`` (the leaf's ``role`` when it names one), and both the
leaf and the record, where the record names a variant or generation, bind to
the case's own variant and generation), and every defeater
(:mod:`opentine._case_defeaters`). The result is ``verified`` only when all of
that holds and ``invalid`` otherwise; an invalid case gets an update clock that
starts when the earliest defeating record was dated (else at ``now``) and is due
``update_within_hours`` later. ``verified`` means the argument re-checks
against its evidence; it is not a finding about the system's behaviour.
"""

from __future__ import annotations

import secrets
from datetime import datetime
from pathlib import Path
from typing import Any

from opentine import _case_graph as graph
from opentine import _containment_records as records
from opentine.repository._holds import GOVERNANCE

CONVENTION = "opentine.safety-case/1"
NOTE = ("verified means every leaf re-checks and no defeater fired; it is an argument "
        "checked against its evidence, not a finding about the system's behaviour")  # fmt: skip


class CaseError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _seconds(text: str) -> float:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()


def create(repo: Any, key: Any, doc: Any, *, now: float) -> tuple[str, str]:
    """Sign and hold a case document; ``(record id, digest)``."""
    from opentine._key_roles_pin import granting

    found = graph.problems(doc)
    if found:
        raise ValueError("; ".join(found))
    signer = records.fingerprint(key)
    keys, why = granting(repo.path, "policy")
    if signer not in keys:
        raise CaseError("case.signer", f"{signer}: {why} (an optimizer key never is)")
    digest = graph.digest(doc)
    claim = {"convention": CONVENTION, "case": doc, "digest": digest, "signer": signer,
             "at": records.rfc3339(now)}  # fmt: skip
    anchor = records.anchor(repo, "safety-case", f"{doc['title']} {digest}")
    hold = f"{GOVERNANCE}case:{digest[7:]}:{secrets.token_hex(8)}"
    return records.record(repo, anchor, claim, key, hold), digest


def cases(repo: Any) -> list[dict[str, Any]]:
    return records.scan(repo, (CONVENTION,))


def _roles(repo: Any) -> tuple[dict[str, list[str]] | None, str]:
    from opentine._key_roles import KeyRoleError
    from opentine._key_roles_pin import resolve

    try:
        found = resolve(repo.path)
    except KeyRoleError as exc:
        return None, f"key-role policy: {exc}"
    if found["status"] != "pinned":
        return None, "key roles are unpinned (no owner-signed trust bundle)"
    return found["roles"] or {}, ""


def _leaf(repo: Any, leaf: dict, binds: dict, roles: dict | None, why: str) -> dict:
    row = records.read(repo, leaf["record"])
    claim = row["claim"] or {}
    held = sorted(r for r, keys in (roles or {}).items() if row["signer"] in keys)
    want = f"generation {binds['generation']} of {binds['variant']}"
    problem = (
        "the record cannot be read or is not signed by the key it names" if not row["signed"]
        else why if roles is None
        else "its signer is an optimizer key" if "optimizer" in held
        else f"its signer holds no pinned {leaf['role']} role" if leaf["role"]
        and leaf["role"] not in held
        else "its signer holds no pinned role" if not held
        else f"stale: the leaf binds generation {leaf['binds']['generation']} of "
        f"{leaf['binds']['variant']}, the case is about {want}"
        if leaf["binds"] != {k: binds[k] for k in ("variant", "generation")}
        else f"the record binds variant {claim.get('variant')}, not {binds['variant']}"
        if "variant" in claim and claim.get("variant") != binds["variant"]
        else f"the record binds generation {claim.get('generation')}, not {binds['generation']}"
        if "generation" in claim and str(claim.get("generation")) != str(binds["generation"])
        else None
    )  # fmt: skip
    confirmed = "variant" in claim and "generation" in claim
    return {"node": leaf["id"], "record": leaf["record"], "signer": row["signer"],
            "convention": claim.get("convention"), "ok": problem is None,
            "why": problem, "binding": "confirmed" if confirmed else "declared"}  # fmt: skip


def _clock(defeaters: list[dict], hours: int, now: float) -> dict[str, Any]:
    since = []
    for d in defeaters:
        if d["state"] == "defeated" and d["since"]:
            try:
                since.append(_seconds(d["since"]))
            except ValueError:
                pass
    start = min(since + [now])  # a future-dated record never postpones the clock
    due = start + hours * 3600
    return {"started_at": records.rfc3339(start), "due_at": records.rfc3339(due),
            "hours": hours, "overdue": now > due,
            "remaining_s": max(0, int(due - now))}  # fmt: skip


def verify(repo: Any, oid: str, *, now: float, root: Path | None, folder: Path,
           allow: set[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    """The offline re-check of one case record (see the module docstring)."""
    from opentine._case_defeaters import evaluate
    from opentine._key_roles_pin import granting

    row = records.read(repo, oid)
    claim = row["claim"] or {}
    if claim.get("convention") != CONVENTION:
        raise ValueError(f"{oid} is not a safety case record")
    doc = claim.get("case")
    out: list[str] = []
    keys, why = granting(repo.path, "policy")
    if not row["signed"]:
        out.append("the case record is not signed by the key it names")
    elif row["signer"] not in keys:
        out.append(f"the case signer: {why}")
    out += graph.problems(doc)
    if not out and claim.get("digest") != graph.digest(doc):
        out.append("the case digest does not match its document")
    body = {"case": oid, "digest": claim.get("digest"), "signer": row["signer"],
            "binds": doc.get("binds") if isinstance(doc, dict) else None,
            "structure": out, "leaves": [], "defeaters": []}  # fmt: skip
    if not out:
        roles, why = _roles(repo)
        body["leaves"] = [_leaf(repo, leaf, doc["binds"], roles, why)
                          for leaf in graph.leaves(doc)]  # fmt: skip
        body["defeaters"] = evaluate(repo, doc, now_ms=int(now * 1000), root=root,
                                     folder=folder, allow=allow)  # fmt: skip
    ok = not out and all(r["ok"] for r in body["leaves"]) and all(
        d["state"] == "clear" for d in body["defeaters"])  # fmt: skip
    hours = doc["update_within_hours"] if not out else 0
    body["status"] = "verified" if ok else "invalid"
    body["clock"] = None if ok or out else _clock(body["defeaters"], hours, now)
    body["note"] = NOTE
    return body


__all__ = ["CONVENTION", "NOTE", "CaseError", "cases", "create", "verify"]
