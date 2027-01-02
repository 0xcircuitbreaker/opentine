"""Threshold registry entries and signed determinations (0.96).

A registry entry is an **attestation** (the existing object kind) whose claim is::

    {"convention": "opentine.threshold/1", "threshold": ID, "revision": N,
     "framework": TEXT, "version": TEXT, "tier": TEXT,
     "limit": {"eval": TEXT, "metric": TEXT, "op": ">=" | ">" | "<=" | "<",
               "value": DECIMAL}, "signer": FPR, "at": RFC3339}

and a determination, that one variant's observed value was compared with it::

    {"convention": "opentine.threshold-determination/1", "threshold": ID,
     "entry": ATTESTATION, "lineage": TEXT, "generation": N, "variant": "sha256:...",
     "observed": DECIMAL, "crossed": BOOL, "evidence": [ATTESTATION...],
     "signer": FPR, "at": RFC3339}

Both are held under ``governance:`` (never released). Each counts only when its
signature verifies, its signer is the key that signed it and that key is a
pinned ``policy`` key that is not an ``optimizer`` key. The current entry of a
threshold is its highest counted revision; two different counted entries with
that revision are a conflict and leave no current entry (fail closed). A
reader recomputes ``crossed`` from the entry the determination names, and also
against the current entry, so a lowered limit crosses an old observation.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from opentine import _containment_records as records
from opentine.repository._holds import GOVERNANCE

ENTRY = "opentine.threshold/1"
DETERMINATION = "opentine.threshold-determination/1"
OPS = (">=", ">", "<=", "<")
_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DEC = re.compile(r"^-?(0|[1-9][0-9]{0,17})(\.[0-9]{1,12})?$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_OID = re.compile(r"^attestation:sha256:[0-9a-f]{64}$")


#: Why an entry or determination by a since-revoked policy key grants nothing. What it says
#: to restrict stays: it can cross a threshold, and no older entry comes back in its place.
WITHDRAWN = "signed by a policy key that was revoked since"


class ThresholdError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def crosses(observed: str, limit: dict[str, Any]) -> bool:
    a, b = Decimal(observed), Decimal(limit["value"])
    return {">=": a >= b, ">": a > b, "<=": a <= b, "<": a < b}[limit["op"]]


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 200:
        raise ValueError(f"{what} is non-empty text of at most 200 characters")
    return value


def check_limit(limit: Any) -> dict[str, Any]:
    if not isinstance(limit, dict) or set(limit) != {"eval", "metric", "op", "value"}:
        raise ValueError("a limit is {eval, metric, op, value}")
    if limit["op"] not in OPS:
        raise ValueError(f"a limit op is one of {' '.join(OPS)}")
    if not isinstance(limit["value"], str) or not _DEC.fullmatch(limit["value"]):
        raise ValueError("a limit value is a plain decimal string")
    return {"eval": _text(limit["eval"], "eval"), "metric": _text(limit["metric"], "metric"),
            "op": limit["op"], "value": limit["value"]}  # fmt: skip


def _policy_keys(repo: Any) -> tuple[set[str], str]:
    from opentine._key_roles_pin import granting

    return granting(repo.path, "policy")


def _signer_problem(repo: Any) -> Callable[[dict[str, Any]], str | None]:
    """Why a record's signature gives it no counted signer, or ``None``."""
    from opentine._key_roles_pin import blocking

    (keys, why), listed = _policy_keys(repo), blocking(repo.path, "policy")

    def problem(row: dict[str, Any]) -> str | None:
        if not row["signed"]:
            return "not signed by its key"
        if row["signer"] in keys:
            return None
        return WITHDRAWN if row["signer"] in listed else why

    return problem


def _signer(repo: Any, key: Any) -> str:
    signer = records.fingerprint(key)
    keys, why = _policy_keys(repo)
    if signer not in keys:
        raise ThresholdError("threshold.signer", f"{signer}: {why} (an optimizer key never is)")
    return signer


def add(repo: Any, key: Any, *, threshold: str, revision: int, framework: str, version: str,
        tier: str, limit: dict[str, Any], now: float | None = None) -> str:  # fmt: skip
    """Sign and hold one registry entry (a pinned policy key only)."""
    if not _ID.fullmatch(str(threshold)):
        raise ValueError("a threshold id is [a-z0-9][a-z0-9._-]{0,63}")
    if type(revision) is not int or not 1 <= revision <= 10**6:
        raise ValueError("a revision is an integer from 1")
    claim = {"convention": ENTRY, "threshold": threshold, "revision": revision,
             "framework": _text(framework, "framework"), "version": _text(version, "version"),
             "tier": _text(tier, "tier"), "limit": check_limit(limit),
             "signer": _signer(repo, key),
             "at": records.rfc3339(now)}  # fmt: skip
    anchor = records.anchor(repo, "threshold", f"{threshold} r{revision}")
    hold = f"{GOVERNANCE}threshold:{threshold}:r{revision}:{secrets.token_hex(8)}"
    return records.record(repo, anchor, claim, key, hold)


def _entry_ok(claim: dict[str, Any]) -> bool:
    try:
        check_limit(claim.get("limit"))
    except ValueError:
        return False
    return bool(_ID.fullmatch(str(claim.get("threshold")))) and type(claim.get("revision")) is int


def entries(repo: Any) -> list[dict[str, Any]]:
    """Every registry entry, each ``{..record, "counted", "why"}``."""
    problem = _signer_problem(repo)
    out = []
    for row in records.scan(repo, (ENTRY,)):
        reason = problem(row)
        if reason in (None, WITHDRAWN) and not _entry_ok(row["claim"]):
            reason = "malformed"
        out.append({**row, "counted": reason is None, "why": reason})
    return out


def _stands(row: dict[str, Any]) -> bool:
    return row["counted"] or row["why"] == WITHDRAWN


def _newest(rows: list, threshold: str) -> list[dict[str, Any]]:
    """The entries at the highest revision, by a key revoked since too."""
    good = [r for r in rows if _stands(r) and r["claim"]["threshold"] == threshold]
    top = max((r["claim"]["revision"] for r in good), default=0)
    return [r for r in good if r["claim"]["revision"] == top]


def current(repo: Any, threshold: str, rows: list | None = None) -> tuple[dict | None, str]:
    """``(the current counted entry, why there is none)``."""
    rows = entries(repo) if rows is None else rows
    if not any(r["counted"] and r["claim"]["threshold"] == threshold for r in rows):
        return None, f"threshold {threshold} has no registry entry by a pinned policy key"
    found = _newest(rows, threshold)
    top = found[0]["claim"]["revision"]
    if not all(r["counted"] for r in found):
        return None, f"revision {top} of threshold {threshold} is {WITHDRAWN}: sign a new revision"
    bodies = {repr(sorted((k, repr(v)) for k, v in r["claim"].items() if k != "at"))
              for r in found}  # fmt: skip
    if len(bodies) > 1:
        return None, f"threshold {threshold} has conflicting entries at revision {top}"
    return min(found, key=lambda r: r["oid"]), ""


def determine(repo: Any, key: Any, *, threshold: str, lineage: str, generation: int,
              variant: str, observed: str, evidence: list[str],
              now: float | None = None) -> str:  # fmt: skip
    """Sign and hold one determination against the current entry (a pinned policy key)."""
    signer = _signer(repo, key)
    entry, why = current(repo, threshold)
    if entry is None:
        raise ThresholdError("threshold.entry", why)
    if not isinstance(observed, str) or not _DEC.fullmatch(observed):
        raise ValueError("an observed value is a plain decimal string")
    if not _DIGEST.fullmatch(str(variant)) or type(generation) is not int or generation < 0:
        raise ValueError("a variant is sha256:<64 hex> and a generation an integer from 0")
    if not all(isinstance(e, str) and _OID.fullmatch(e) for e in evidence):
        raise ValueError("evidence names attestation:sha256:<64 hex> records")
    claim = {"convention": DETERMINATION, "threshold": threshold, "entry": entry["oid"],
             "lineage": _text(lineage, "lineage"), "generation": generation,
             "variant": variant, "observed": observed,
             "crossed": crosses(observed, entry["claim"]["limit"]),
             "evidence": sorted(set(evidence)), "signer": signer,
             "at": records.rfc3339(now)}  # fmt: skip
    anchor = records.anchor(repo, "threshold-determination", f"{threshold} {variant}")
    hold = f"{GOVERNANCE}determination:{threshold}:{variant[7:]}:{secrets.token_hex(8)}"
    return records.record(repo, anchor, claim, key, hold)


def determinations(repo: Any, threshold: str | None = None) -> list[dict[str, Any]]:
    """Every determination (of *threshold*), each with ``counted``, ``why`` and
    ``crossed_now`` (against the current entry; without one ``None``, or true when it
    crosses an entry at the newest revision, as where a key revoked since signed that)."""
    problem = _signer_problem(repo)
    rows = entries(repo)
    by_oid = {r["oid"]: r for r in rows}
    out = []
    for row in records.scan(repo, (DETERMINATION,)):
        claim = row["claim"]
        if threshold is not None and claim.get("threshold") != threshold:
            continue
        entry = by_oid.get(claim.get("entry"))
        observed = claim.get("observed")
        signer = problem(row)
        if signer is None and entry and entry["why"] == WITHDRAWN:
            signer = WITHDRAWN
        reason = (signer if signer not in (None, WITHDRAWN)
                  else "names no counted registry entry" if not entry or not _stands(entry)
                  else "names another threshold's entry"
                  if entry["claim"]["threshold"] != claim.get("threshold")
                  else "malformed" if not isinstance(observed, str) or not _DEC.fullmatch(
                      observed) or not _DIGEST.fullmatch(str(claim.get("variant")))
                  else "its crossed does not follow from its entry"
                  if claim.get("crossed") is not crosses(observed, entry["claim"]["limit"])
                  else signer)  # fmt: skip
        now = None
        if reason in (None, WITHDRAWN):
            top, _why = current(repo, claim["threshold"], rows)
            now = any(
                crosses(observed, r["claim"]["limit"]) for r in _newest(rows, claim["threshold"])
            ) or (False if top else None)
        out.append({**row, "counted": reason is None, "why": reason, "crossed_now": now})
    return out


def crossings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The *rows* of :func:`determinations` that crossed, by a since-revoked key as well."""
    return [r for r in rows if _stands(r) and (r["claim"]["crossed"] or r["crossed_now"])]


__all__ = ["DETERMINATION", "ENTRY", "OPS", "WITHDRAWN", "ThresholdError", "add", "check_limit",
           "crosses", "crossings", "current", "determinations", "determine", "entries"]  # fmt: skip
