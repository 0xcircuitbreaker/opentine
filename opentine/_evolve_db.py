"""The normalized program DB every optimizer adapter yields (0.98, experimental).

An adapter (:mod:`opentine._evolve_adapters`) turns a framework's checkpoint
into one shape, ``opentine-program-db/1``::

    {"framework": "openevolve", "framework_version": "X.Y.Z",
     "checkpoint": "iteration-12",
     "programs": [{"id": "...", "code_sha256": HEX, "parents": ["id", ...],
                   "generation": null | N, "island": null | N,
                   "scores": {"name": "decimal text"},
                   "status": "accepted" | "rejected", "reason": "..."}]}

Programs sort by id; parents name programs in the same DB. :func:`db_sha256`
is the sha256 of its JCS, the digest a checkpoint snapshot signs. Each program
maps to a lineage variant whose ``code_tree`` is its code digest and whose
``config`` is the digest of its program metadata (framework, id, parents,
generation, island, scores), so a variant record commits to its scores.
"""

from __future__ import annotations

import hashlib
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from opentine.kernel import canonical_json

SCHEMA = "opentine-program-db/1"
STATUSES = ("accepted", "rejected")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HEX_RE = re.compile(r"[0-9a-f]{64}")
_PROGRAM = ("id", "code_sha256", "parents", "generation", "island", "scores", "status", "reason")
MAX_PROGRAMS = 20_000


class ProgramDBError(ValueError):
    """A program DB that does not follow ``opentine-program-db/1``."""


def score(value: Any, where: str) -> str:
    """A finite number as its exact decimal text; booleans and NaN refused."""
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal, str)):
        raise ProgramDBError(f"{where}: a score is a number")
    try:
        number = Decimal(repr(value) if isinstance(value, float) else str(value))
    except InvalidOperation as exc:
        raise ProgramDBError(f"{where}: a score is a number") from exc
    if not number.is_finite():
        raise ProgramDBError(f"{where}: a score is finite (no NaN or Infinity)")
    return str(number)


def scores(found: Any, where: str) -> dict[str, str]:
    """The numeric entries of a metrics object as decimal text (others are left out)."""
    if not isinstance(found, dict):
        raise ProgramDBError(f"{where}: metrics are an object")
    out = {}
    for name, value in found.items():
        if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
            continue
        if not (isinstance(name, str) and _NAME_RE.fullmatch(name)):
            raise ProgramDBError(f"{where}: invalid metric name {name!r}")
        out[name] = score(value, f"{where} {name}")
    return out


def code_sha256(code: Any, where: str) -> str:
    if not isinstance(code, str):
        raise ProgramDBError(f"{where}: a program's code is text")
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _int(value: Any, where: str) -> int | None:
    if value is not None and (type(value) is not int or value < 0):
        raise ProgramDBError(f"{where} is null or a whole number")
    return value


def _program(row: Any) -> dict[str, Any]:
    if not (isinstance(row, dict) and set(row) == set(_PROGRAM)):
        raise ProgramDBError(f"a program is {{{', '.join(_PROGRAM)}}}")
    ident = row["id"]
    if not (isinstance(ident, str) and _ID_RE.fullmatch(ident)):
        raise ProgramDBError(f"invalid program id {ident!r}")
    if not (isinstance(row["code_sha256"], str) and _HEX_RE.fullmatch(row["code_sha256"])):
        raise ProgramDBError(f"program {ident}: code_sha256 is 64 hex")
    parents = row["parents"]
    if not (isinstance(parents, list) and all(isinstance(p, str) for p in parents)
            and len(set(parents)) == len(parents) and ident not in parents):  # fmt: skip
        raise ProgramDBError(f"program {ident}: parents are distinct other program ids")
    _int(row["generation"], f"program {ident}: generation")
    _int(row["island"], f"program {ident}: island")
    if not isinstance(row["scores"], dict):
        raise ProgramDBError(f"program {ident}: scores are an object")
    for name, value in row["scores"].items():
        if not (isinstance(name, str) and _NAME_RE.fullmatch(name)) or score(value, ident) != value:
            raise ProgramDBError(f"program {ident}: score {name!r} is not canonical decimal text")
    if row["status"] not in STATUSES:
        raise ProgramDBError(f"program {ident}: status is accepted or rejected")
    if not isinstance(row["reason"], str) or (row["status"] == "rejected") != bool(row["reason"]):
        raise ProgramDBError(f"program {ident}: a rejected program, and only one, has a reason")
    return row


def check(db: Any) -> dict[str, Any]:
    """*db*, checked against ``opentine-program-db/1``; raises :class:`ProgramDBError`."""
    keys = {"framework", "framework_version", "checkpoint", "programs"}
    if not (isinstance(db, dict) and set(db) == keys):
        raise ProgramDBError(f"a program DB is {{{', '.join(sorted(keys))}}}")
    for name in ("framework", "framework_version", "checkpoint"):
        if not (isinstance(db[name], str) and _ID_RE.fullmatch(db[name])):
            raise ProgramDBError(f"invalid {name} {db[name]!r}")
    rows = db["programs"]
    if not (isinstance(rows, list) and 0 < len(rows) <= MAX_PROGRAMS):
        raise ProgramDBError(f"a program DB holds 1 to {MAX_PROGRAMS} programs")
    rows = [_program(r) for r in rows]
    ids = [r["id"] for r in rows]
    if ids != sorted(set(ids)):
        raise ProgramDBError("programs are sorted by id, each once")
    known = set(ids)
    for row in rows:
        missing = [p for p in row["parents"] if p not in known]
        if missing:
            raise ProgramDBError(f"program {row['id']}: parent {missing[0]} is not in the DB")
    return db


def build(framework: str, version: str, checkpoint: str, rows: list[dict]) -> dict[str, Any]:
    """A checked DB from adapter rows (sorted here)."""
    db = {"framework": framework, "framework_version": version, "checkpoint": checkpoint,
          "programs": sorted(rows, key=lambda r: str(r.get("id")))}  # fmt: skip
    return check(db)


def db_sha256(db: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(db)).hexdigest()


def artifacts(db: dict[str, Any], row: dict[str, Any]) -> dict[str, str]:
    """The lineage artifacts of one program: its code and its program metadata."""
    meta = {"framework": db["framework"], "program": row["id"], "parents": row["parents"],
            "generation": row["generation"], "island": row["island"],
            "scores": row["scores"]}  # fmt: skip
    return {"code_tree": "sha256:" + row["code_sha256"],
            "config": "sha256:" + hashlib.sha256(canonical_json(meta)).hexdigest()}  # fmt: skip


def variants(db: dict[str, Any]) -> dict[str, str]:
    """``{program id: lineage variant id}``."""
    from opentine._lineage import variant_id

    return {row["id"]: variant_id(artifacts(db, row)) for row in db["programs"]}


__all__ = ["MAX_PROGRAMS", "SCHEMA", "STATUSES", "ProgramDBError", "artifacts", "build",
           "check", "code_sha256", "db_sha256", "score", "scores", "variants"]  # fmt: skip
