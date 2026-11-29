"""Signed program-DB checkpoint snapshots and ``tine lineage resume-check`` (0.98).

An optimizer keeps its program DB (programs, parents, islands, scores) in files
a candidate with filesystem access can rewrite before the framework resumes.
``tine lineage snapshot`` signs the normalized DB (:mod:`opentine._evolve_db`)
at a checkpoint as an existing ``attestation`` (tine-attest/2, Ed25519) under
the ``opentine.lineage.checkpoint`` claim convention (docs/LINEAGE.md)::

    {"convention": "opentine.lineage.checkpoint", "run": "run:sha256:HEX",
     "db_sha256": HEX, "db": {opentine-program-db/1}}

filed as ``LINEAGE_FOLDER/checkpoints/DB_SHA256.json``. The signer must be a
key the owner-pinned trust bundle names as ``runner`` and never as
``optimizer`` (:func:`opentine._key_roles_pin.granting`); the signer field must
be the key that signed. ``resume-check`` recomputes the DB from the archive and
refuses (fail closed) when no trusted snapshot names its framework and
checkpoint, when an untrusted one does, or when any program was added or
removed or its code, parents, generation, island, scores or status changed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opentine._evolve_db import check, db_sha256
from opentine._lineage import HEX_RE, RUN_RE, loads, signed

CONVENTION = "opentine.lineage.checkpoint"
ROLE = "runner"
FOLDER = "checkpoints"
_FIELDS = (("code_sha256", "code"), ("parents", "parent"), ("generation", "generation"),
           ("island", "island"), ("scores", "score"), ("status", "status"))  # fmt: skip


class SnapshotError(ValueError):
    """A snapshot that may not be signed."""


def _store(repo_path: Path | None) -> Path | None:
    return None if repo_path is None else Path(repo_path) / ".tine"


def sign(key: Any, db: dict[str, Any], *, run: str, folder: Path, repo_path: Path | None,
         at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Sign and file the snapshot of *db*; only a pinned non-optimizer runner key may."""
    from opentine._key_roles import OPTIMIZER, KeyRoleError
    from opentine._key_roles_pin import granting, resolve
    from opentine._promote import _now, _who
    from opentine.attest_signing import sign_attestation

    if not RUN_RE.fullmatch(run):
        raise SnapshotError("--run must be a run:sha256: oid (the optimizer run)")
    who = _who(key)
    try:
        held = resolve(_store(repo_path)).get("roles") or {}
    except KeyRoleError:
        held = {}  # granting below refuses with the reason
    if who in set(held.get(OPTIMIZER, [])):
        raise SnapshotError(f"{who} is an optimizer key: it may not sign a checkpoint snapshot")
    keys, why = granting(_store(repo_path), ROLE)
    if who not in keys:
        raise SnapshotError(f"{who} may not sign a checkpoint snapshot: {why}")
    digest = db_sha256(check(db))
    claim = {"convention": CONVENTION, "run": run, "db_sha256": digest, "db": db}
    payload = {"claim": claim, "evidence_ids": [], "signer": who, "target_id": run}
    doc = {**payload, "signature": sign_attestation(payload, key, algorithm="ed25519",
                                                     signed_at=at or _now())}  # fmt: skip
    path = Path(folder) / FOLDER / f"{digest}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        path.write_bytes((json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return {"ok": True, "snapshot": digest, "record": path.as_posix(), "signer": who,
            "framework": db["framework"], "checkpoint": db["checkpoint"],
            "programs": len(db["programs"])}  # fmt: skip


def _opened(path: Path, keys: set[str]) -> tuple[dict[str, Any] | None, str]:
    """``(db, "")`` for a trusted snapshot file, else ``(db or None, why not)``."""
    from opentine._signing_pins import used_key_fingerprint

    try:
        doc = loads(path.read_bytes())
        claim = doc["claim"]
        db = check(claim["db"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError, UnicodeDecodeError):
        return None, "unreadable or malformed"
    if not (isinstance(claim, dict) and set(claim) == {"convention", "run", "db_sha256", "db"}
            and claim["convention"] == CONVENTION and isinstance(claim["run"], str)
            and RUN_RE.fullmatch(claim["run"]) and isinstance(claim["db_sha256"], str)
            and HEX_RE.fullmatch(claim["db_sha256"])):  # fmt: skip
        return db, "not an opentine.lineage.checkpoint claim"
    if claim["db_sha256"] != db_sha256(db) or path.name != f"{claim['db_sha256']}.json":
        return db, "its digest does not match its DB or its file name"
    if not signed(doc) or used_key_fingerprint(doc["signature"]) != doc.get("signer"):
        return db, "the signature does not verify under the key the signer field names"
    if doc["signer"] not in keys:
        return db, f"signer {doc['signer']} is not a pinned non-optimizer {ROLE} key"
    return db, ""


def snapshots(folder: Path, repo_path: Path | None, framework: str,
              checkpoint: str) -> tuple[list[dict[str, Any]], list[str]]:  # fmt: skip
    """``(trusted DBs, problems)`` of the snapshots naming *framework* at *checkpoint*."""
    from opentine._key_roles_pin import granting

    keys, _ = granting(_store(repo_path), ROLE)
    trusted, problems = [], []
    where = Path(folder) / FOLDER
    for path in sorted(where.glob("*.json")) if where.is_dir() else []:
        db, why = _opened(path, keys)
        if db is not None and (db["framework"], db["checkpoint"]) != (framework, checkpoint):
            continue
        if why:
            problems.append(f"{path.name}: {why}")
        else:
            trusted.append(db)
    return trusted, problems


def compare(signed_db: dict[str, Any], now: dict[str, Any]) -> list[dict[str, str]]:
    """Every difference between the signed DB and the one recomputed now."""
    old = {r["id"]: r for r in signed_db["programs"]}
    new = {r["id"]: r for r in now["programs"]}
    found = [{"code": "resume.program-removed", "program": i, "detail": "in the signed snapshot,"
              " not in the checkpoint"} for i in sorted(set(old) - set(new))]  # fmt: skip
    found += [{"code": "resume.program-added", "program": i, "detail": "in the checkpoint, not "
               "in the signed snapshot"} for i in sorted(set(new) - set(old))]  # fmt: skip
    for ident in sorted(set(old) & set(new)):
        for field, code in _FIELDS:
            if old[ident][field] != new[ident][field]:
                found.append({"code": f"resume.{code}-altered", "program": ident,
                              "detail": f"{field}: signed {json.dumps(old[ident][field])}, "
                                        f"now {json.dumps(new[ident][field])}"})  # fmt: skip
    if signed_db["framework_version"] != now["framework_version"]:
        found.append({"code": "resume.format-changed", "program": "",
                      "detail": f"signed under {signed_db['framework_version']}"})  # fmt: skip
    return found


def resume_check(db: dict[str, Any], folder: Path, repo_path: Path | None) -> dict[str, Any]:
    """Whether the checkpoint *db* may resume: exactly its trusted signed snapshot."""
    trusted, problems = snapshots(folder, repo_path, db["framework"], db["checkpoint"])
    findings = [{"code": "resume.snapshot-untrusted", "program": "", "detail": p}
                for p in problems]  # fmt: skip
    if not trusted:
        findings.append({"code": "resume.snapshot-missing", "program": "",
                         "detail": f"no trusted snapshot of {db['framework']} at "
                                   f"{db['checkpoint']}"})  # fmt: skip
    elif len(trusted) > 1:
        findings.append(
            {
                "code": "resume.snapshot-ambiguous",
                "program": "",
                "detail": f"{len(trusted)} trusted snapshots name this checkpoint",
            }
        )
    else:
        findings += compare(trusted[0], db)
    return {"ok": not findings, "framework": db["framework"], "checkpoint": db["checkpoint"],
            "db_sha256": db_sha256(db), "programs": len(db["programs"]),
            "snapshot": db_sha256(trusted[0]) if len(trusted) == 1 else None,
            "findings": findings}  # fmt: skip


__all__ = ["CONVENTION", "FOLDER", "ROLE", "SnapshotError", "compare", "resume_check", "sign",
           "snapshots"]  # fmt: skip
