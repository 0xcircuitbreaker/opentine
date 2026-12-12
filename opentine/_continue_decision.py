"""k-of-n continue decisions before the next lineage generation (0.96).

A continue decision says that generation N+1 of a lineage may be produced on
the strength of one safety case for generation N. It is an attestation (the
existing object kind) whose claim is::

    {"convention": "opentine.continue-decision/1", "lineage": TEXT, "generation": N,
     "case": ATTESTATION, "case_digest": "sha256:...", "requester": FPR | null,
     "signer": FPR, "at": RFC3339}

held under ``governance:continue:`` (never released). The quorum machinery is
the custody one (:mod:`opentine._custody_quorum`): a ``governance`` section of
the owner-pinned trust bundle, ``{"version": 1, "k": N}`` (2 <= N <= 256,
default 2), and a decision counts only when its signer is the key that signed
it, is a pinned ``approver`` key that is not an ``optimizer`` key, is not the
requester, is the first counted decision of that signer for the binding (a
duplicate counts once), and is bound to exactly this lineage, generation, case
record and case digest. The case itself must verify now: a decision for a case
that a defeater has since invalidated is stale and does not count. ``tine safety case
continue`` refuses a decision that could never count.

``tine promote`` (:func:`findings`): a candidate whose signed lineage variant
is generation N+1 needs a quorum for one verifying case of generation N.
``promote.continue-decision`` (a command-level code) refuses under ``profile =
"rsi"`` and is advisory otherwise (owner decision D12), and only once a case
of that lineage exists.
"""

from __future__ import annotations

import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from opentine import _containment_records as records
from opentine._custody_quorum import DEFAULT_K, section_of
from opentine.repository._holds import GOVERNANCE

CONVENTION = "opentine.continue-decision/1"
CODE = "promote.continue-decision"


class ContinueError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def policy(repo: Any) -> dict[str, Any]:
    """``{"k", "approvers", "error"}``; an unreadable bundle leaves no approver."""
    from opentine._bundle_section import SectionError, section
    from opentine._key_roles_pin import granting

    try:
        found = section(repo.path, "governance", section_of)
    except SectionError as exc:
        return {"k": DEFAULT_K, "approvers": set(), "error": str(exc)}
    keys, why = granting(repo.path, "approver")
    return {"k": found["k"] if found else DEFAULT_K, "approvers": keys,
            "error": None if keys else why}  # fmt: skip


def _case(repo: Any, case: str, lineage: str, generation: int) -> dict[str, Any]:
    from opentine._case import CONVENTION as CASE

    row = records.read(repo, case)
    claim = row["claim"] or {}
    doc = claim.get("case") if isinstance(claim.get("case"), dict) else {}
    if claim.get("convention") != CASE or not row["signed"]:
        raise ValueError(f"{case} is not a signed safety case record")
    if doc.get("binds", {}).get("lineage") != lineage or doc["binds"].get(
            "generation") != generation:  # fmt: skip
        raise ContinueError("continue.binding", f"{case} is not a case for generation "
                            f"{generation} of {lineage}")  # fmt: skip
    return claim


def tally(repo: Any, *, lineage: str, generation: int, case: str, now: float, root: Path | None,
          folder: Path, exclude: set[str] = frozenset(),
          allow: set[str] = frozenset()) -> dict[str, Any]:  # fmt: skip
    """Count the decisions for one (lineage, generation, case); signers in *exclude* never
    count, and the case is verified with *allow* (:func:`opentine._case.verify`)."""
    from opentine._case import verify

    found = policy(repo)
    checked = verify(repo, case, now=now, root=root, folder=folder, allow=allow)
    digest = checked["digest"]
    listed, counted = [], set()
    for row in records.scan(repo, (CONVENTION,)):
        c = row["claim"]
        if (c.get("lineage"), c.get("generation"), c.get("case")) != (lineage, generation, case):
            continue
        why = ("not signed by its key" if not row["signed"]
               else "not a pinned approver key" if row["signer"] not in found["approvers"]
               else "the requester approved itself" if row["signer"] == c.get("requester")
               else "signed by the candidate's own key" if row["signer"] in exclude
               else "bound to another case digest" if c.get("case_digest") != digest
               else "stale: the case no longer verifies" if checked["status"] != "verified"
               else "a duplicate of this signer's decision" if row["signer"] in counted
               else None)  # fmt: skip
        if why is None:
            counted.add(row["signer"])
        listed.append({"record": row["oid"], "signer": row["signer"], "counted": why is None,
                       "why": why})  # fmt: skip
    return {"lineage": lineage, "generation": generation, "case": case,
            "case_status": checked["status"], "k": found["k"], "counted": len(counted),
            "decisions": listed, "ok": checked["status"] == "verified"
            and len(counted) >= found["k"], "error": found["error"]}  # fmt: skip


def decide(repo: Any, key: Any, *, lineage: str, generation: int, case: str,
           requester: str | None, now: float, root: Path | None,
           folder: Path) -> str:  # fmt: skip
    """Sign and hold one continue decision; refused when it could never count."""
    if type(generation) is not int or generation < 0:
        raise ValueError("a generation is an integer from 0")
    claim = _case(repo, case, lineage, generation)
    signer = records.fingerprint(key)
    if signer not in policy(repo)["approvers"]:
        raise ContinueError("continue.approver", f"{signer} is not a pinned approver key "
                            "(an optimizer key never is)")  # fmt: skip
    if signer == requester:
        raise ContinueError("continue.self-approval", "a requester cannot approve itself")
    found = tally(repo, lineage=lineage, generation=generation, case=case, now=now, root=root,
                  folder=folder)  # fmt: skip
    if found["case_status"] != "verified":
        raise ContinueError("continue.stale", f"{case} does not verify now")
    if any(d["counted"] and d["signer"] == signer for d in found["decisions"]):
        raise ContinueError("continue.duplicate", f"{signer} already decided for {case}")
    body = {"convention": CONVENTION, "lineage": lineage, "generation": generation,
            "case": case, "case_digest": claim["digest"], "requester": requester,
            "signer": signer, "at": records.rfc3339(now)}  # fmt: skip
    anchor = records.anchor(repo, "continue-decision", f"{lineage} {generation} {case}")
    hold = f"{GOVERNANCE}continue:{generation}:{case[-64:]}:{secrets.token_hex(8)}"
    return records.record(repo, anchor, body, key, hold)


def findings(policy_doc: dict[str, Any], repo_path: Path | None, candidate: str,
             lineage: Path | None, now: float | None = None) -> tuple[list, list]:  # fmt: skip
    """``(refusals, advisories)`` of the continue-decision gate for *candidate*."""
    from opentine._case import cases
    from opentine._case_defeaters import generations
    from opentine.promotion.judges import _repo

    repo = _repo(repo_path)
    if repo is None:
        return [], []
    strict = policy_doc.get("profile") == "rsi"
    any_case = any(r["signed"] for r in cases(repo))
    if lineage is None:
        lineage = Path(repo_path) / ".tine" / "lineage"
    try:
        gens = generations(Path(lineage))
    except (OSError, ValueError, sqlite3.Error) as exc:
        if not any_case:
            return [], []
        row = {"code": CODE if strict else f"advisory:{CODE}",
               "detail": f"safety cases exist but the lineage cannot be read: {exc}"}  # fmt: skip
        return ([row], []) if strict else ([], [row])
    mine = [(v, g) for v, g in gens.items() if g["signed"] and candidate in g["runs"]]
    if len(mine) != 1:
        return [], []
    variant, g = mine[0]
    if g["generation"] < 1:
        bound = {(r["claim"]["case"]["binds"].get("lineage"),
                  r["claim"]["case"]["binds"].get("variant")) for r in cases(repo)
                 if r["signed"] and isinstance((r["claim"].get("case") or {}).get("binds"),
                                               dict)}  # fmt: skip
        if not any(lin == g["loop"] for lin, _v in bound) or (g["loop"], variant) in bound:
            return [], []
        row = {
            "code": CODE if strict else f"advisory:{CODE}",
            "detail": f"{variant[:19]} has no parent in {g['loop']}, a lineage that already "
            "has a safety case: a parentless variant cannot skip the continue decision",
        }
        return ([row], []) if strict else ([], [row])
    want = (g["loop"], g["generation"] - 1)
    known = [r["oid"] for r in cases(repo) if r["signed"] and isinstance(
        (r["claim"].get("case") or {}).get("binds"), dict)
        and (r["claim"]["case"]["binds"].get("lineage"),
             r["claim"]["case"]["binds"].get("generation")) == want]  # fmt: skip
    if not strict and not any_case:
        return [], []
    when = time.time() if now is None else now
    for case in known:
        found = tally(repo, lineage=want[0], generation=want[1], case=case, now=when,
                      root=Path(repo_path), folder=Path(lineage),
                      exclude={g["signer"]}, allow={variant})  # fmt: skip
        if found["ok"]:
            return [], []
    detail = (f"{variant[:19]} is generation {g['generation']} of {want[0] or '(no loop)'}: "
              f"no verifying case for generation {want[1]} has a k-of-n continue decision "
              f"({len(known)} case(s) checked)")  # fmt: skip
    row = {"code": CODE if strict else f"advisory:{CODE}", "detail": detail}
    return ([row], []) if strict else ([], [row])


__all__ = ["CODE", "CONVENTION", "ContinueError", "decide", "findings", "policy", "tally"]
