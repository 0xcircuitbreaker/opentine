"""Imported sandbox violations as signed containment evidence on a run (0.97).

``tine safety containment import-violations RUN FILE --format srt|agents-sdk --key-file KEY``
signs one attestation (an existing object kind) per violation onto the run
object, under the claim convention ``opentine.sandbox-violation/1``::

    {"convention": "opentine.sandbox-violation/1", "run": OID, "run_id": ID,
     "violation": {...}, "mark": "sha256:..", "imported_at": TIME}

and one ``opentine.sandbox-violation-import/1`` claim per import, naming the
export's digest and the mark of every violation it held. Both are held under
``containment:`` (never released). The import refuses an export whose events
name another run (or none), a violation already on the run, and a signer that
is not a pinned ``runner`` or ``auditor`` key (never an ``optimizer`` key).

:func:`listing` reads every such attestation in the object store (held or not,
so dropping a hold row hides nothing) and reports command-level findings:

``fail:containment.violation-unsigned``  the record's signature is not by the key
                                         it names, or that key holds no pinned role;
``fail:containment.violation-edited``    its mark is not the digest of its violation,
                                         or it names another run than its target;
``fail:containment.violation-missing``   an import names a violation the run no
                                         longer carries (a dropped record).
"""

from __future__ import annotations

import time
from typing import Any

from opentine import _containment_records as records
from opentine import _sandbox_violations as sv

CONVENTION = "opentine.sandbox-violation/1"
IMPORT = "opentine.sandbox-violation-import/1"
HOLD = "containment:violation:"
IMPORT_HOLD = "containment:violation-import:"
ROLES = ("runner", "auditor")


def _pinned(repo: Any, signer: Any) -> bool:
    return any(records.role_state(repo, signer, r) == "verified" for r in ROLES)


def _rows(repo: Any, run: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows = [r for r in records.scan(repo, (CONVENTION, IMPORT)) if r["target"] == run]
    return ([r for r in rows if r["claim"]["convention"] == CONVENTION],
            [r for r in rows if r["claim"]["convention"] == IMPORT])  # fmt: skip


def _problem(repo: Any, run: str, row: dict[str, Any]) -> tuple[str, str] | None:
    claim = row["claim"]
    if not row["signed"]:
        return "violation-unsigned", "the record is not signed by the key its signer names"
    if not _pinned(repo, row["signer"]):
        return "violation-unsigned", f"{row['signer']} is not a pinned runner or auditor key"
    if claim.get("run") != run:
        return "violation-edited", "the record names another run than the one it is on"
    if claim.get("convention") == CONVENTION:
        violation = claim.get("violation")
        if not isinstance(violation, dict) or sv.mark(violation) != claim.get("mark"):
            return "violation-edited", "the mark is not the digest of the recorded violation"
    return None


def listing(repo: Any, run: str) -> dict[str, Any]:
    """``{"ok", "run", "violations", "imports", "findings"}`` for one run."""
    found: list[dict[str, Any]] = []
    violations, imports = _rows(repo, run)
    good: set[str] = set()
    shown = []
    for row in violations + imports:
        problem = _problem(repo, run, row)
        if problem:
            found.append({"code": f"fail:containment.{problem[0]}", "record": row["oid"],
                          "message": problem[1]})  # fmt: skip
        elif row in violations:
            good.add(row["claim"]["mark"])
        if row in violations:
            v = row["claim"].get("violation") if isinstance(row["claim"], dict) else None
            shown.append({"record": row["oid"], "mark": row["claim"].get("mark"),
                          "valid": problem is None, "violation": v})  # fmt: skip
    for row in imports:
        marks = row["claim"].get("marks")
        for m in sorted(set(marks) if isinstance(marks, list) else ()):
            if m not in good:
                found.append(
                    {
                        "code": "fail:containment.violation-missing",
                        "record": row["oid"],
                        "message": f"the import names {m}, the run does not carry it",
                    }
                )
    return {"ok": not found, "run": run, "violations": shown,
            "imports": [r["oid"] for r in imports], "findings": found}  # fmt: skip


def import_file(repo: Any, run: str, fmt: str, raw: bytes, key: Any,
                at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Sign and hold every new violation of the export *raw* onto *run*."""
    import hashlib

    signer = records.fingerprint(key)
    if not _pinned(repo, signer):
        raise PermissionError("refusing: violations are signed by a pinned runner or auditor "
                              "key, never an optimizer key")  # fmt: skip
    run_id = repo.load_run(run).id
    found, names = sv.parse(fmt, raw)
    for violation, name in zip(found, names, strict=True):
        if name not in (run_id, run):
            raise ValueError(f"{violation['event']} names run {name!r}, not {run_id}: refusing "
                             "the whole export")  # fmt: skip
    at = at or records.rfc3339(time.time())
    have = {r["claim"]["mark"] for r in _rows(repo, run)[0] if _problem(repo, run, r) is None}
    recorded, duplicates, marks = [], [], []
    for violation in found:
        m = sv.mark(violation)
        marks.append(m)
        if m in have:
            duplicates.append(m)
            continue
        claim = {"convention": CONVENTION, "run": run, "run_id": run_id,
                 "violation": violation, "mark": m, "imported_at": at}  # fmt: skip
        recorded.append(records.record(repo, run, claim, key, f"{HOLD}{run}:{m[7:39]}"))
        have.add(m)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    summary = None
    if recorded:
        claim = {"convention": IMPORT, "run": run, "format": fmt, "file_digest": digest,
                 "marks": sorted(set(marks)), "imported_at": at}  # fmt: skip
        summary = records.record(repo, run, claim, key, f"{IMPORT_HOLD}{run}:{digest[7:39]}:{at}")
    return {"run": run, "format": fmt, "file_digest": digest, "violations": len(found),
            "recorded": recorded, "duplicates": duplicates, "import": summary}  # fmt: skip


def lines(repo: Any, run: str) -> list[str]:
    """Short lines for ``tine show``: one per violation, then any failed finding."""
    body = listing(repo, run)
    out = [f"violation {v['violation'].get('category')} {v['violation'].get('operation')} "
           f"{v['violation'].get('resource')}" for v in body["violations"]
           if v["valid"] and isinstance(v["violation"], dict)]  # fmt: skip
    return out + [f"{f['code']}: {f['message']}" for f in body["findings"]]


__all__ = ["CONVENTION", "HOLD", "IMPORT", "IMPORT_HOLD", "ROLES", "import_file", "lines",
           "listing"]  # fmt: skip
