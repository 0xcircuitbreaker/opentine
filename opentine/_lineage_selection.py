"""``tine lineage select``: a signed record of one selection step (0.92).

A loop that keeps some candidates and drops others records every candidate it
considered, accepted *and* rejected, with the cascade stages that decided. The
record is an existing ``attestation`` (tine-attest/2, Ed25519) on the selection
run under the ``opentine.lineage.selection`` claim convention (docs/LINEAGE.md)::

    {"convention": "opentine.lineage.selection",
     "selection_run": "run:sha256:HEX", "parents": ["sha256:HEX", ...],
     "generation": null | "TEXT", "loop": null | "LOOP", "plan_sha256": null | HEX,
     "selector_artifact": null | "sha256:HEX",
     "stages": [{"name", "metric", "comparator", "threshold"}],
     "candidates": [{"variant", "verdict": "accepted"|"rejected", "stage", "reason"}],
     "rejects_segment": null | {"root": HEX, "count": N}}

``rejects_segment`` carries bulk rejects as a Merkle root and a count; the count
is part of the candidate count. Records are filed under
``LINEAGE_FOLDER/selections/HEX.json``, named by the sha256 of the claim.
"""

from __future__ import annotations

import hashlib
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine._lineage import DIGEST_RE, HEX_RE, LOOP_RE, RUN_RE, loads, signed
from opentine.kernel import canonical_json

CONVENTION = "opentine.lineage.selection"
VERDICTS = ("accepted", "rejected")
COMPARATORS = (">=", ">", "<=", "<")
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CLAIM = ("convention", "selection_run", "parents", "generation", "loop", "plan_sha256",
          "selector_artifact", "stages", "candidates", "rejects_segment")  # fmt: skip
MAX_CANDIDATES = 100_000  # per record; more rejects go in rejects_segment


class SelectionError(ValueError):
    """A selection record that is malformed or may not be signed."""


def _stage(row: Any) -> dict[str, str]:
    if not (isinstance(row, dict) and set(row) == {"name", "metric", "comparator", "threshold"}):
        raise SelectionError("a stage is {name, metric, comparator, threshold}")
    if not (isinstance(row["name"], str) and _NAME_RE.fullmatch(row["name"])):
        raise SelectionError(f"invalid stage name: {row['name']!r}")
    if not (isinstance(row["metric"], str) and row["metric"]):
        raise SelectionError("a stage names its metric")
    if row["comparator"] not in COMPARATORS:
        raise SelectionError(f"a stage comparator is one of {', '.join(COMPARATORS)}")
    try:
        if not isinstance(row["threshold"], str) or not Decimal(row["threshold"]).is_finite():
            raise InvalidOperation
    except InvalidOperation as exc:
        raise SelectionError("a stage threshold is a finite decimal string") from exc
    return dict(row)


def _candidate(row: Any, stages: set[str]) -> dict[str, Any]:
    if not (isinstance(row, dict) and set(row) == {"variant", "verdict", "stage", "reason"}):
        raise SelectionError("a candidate is {variant, verdict, stage, reason}")
    if not (isinstance(row["variant"], str) and DIGEST_RE.fullmatch(row["variant"])):
        raise SelectionError("a candidate variant is a sha256:HEX variant id")
    if row["verdict"] not in VERDICTS:
        raise SelectionError("a candidate verdict is accepted or rejected")
    if not isinstance(row["reason"], str):
        raise SelectionError("a candidate reason is text")
    if row["verdict"] == "rejected":
        if not row["reason"]:
            raise SelectionError(f"rejected candidate {row['variant']} needs a reason")
        if stages and row["stage"] not in stages:
            raise SelectionError(f"rejected candidate {row['variant']} names no recorded stage")
    elif row["stage"] is not None:
        raise SelectionError(f"accepted candidate {row['variant']} names a stage")
    return dict(row)


def check_claim(claim: Any) -> dict[str, Any]:
    """The claim, checked; raises :class:`SelectionError`."""
    if not (isinstance(claim, dict) and set(claim) == set(_CLAIM)):
        raise SelectionError("the claim's fields are not the convention's")
    if claim["convention"] != CONVENTION:
        raise SelectionError(f"not an {CONVENTION} claim")
    if not (isinstance(claim["selection_run"], str) and RUN_RE.fullmatch(claim["selection_run"])):
        raise SelectionError("selection_run must be a run:sha256: oid")
    parents = claim["parents"]
    if not (isinstance(parents, list) and all(
            isinstance(p, str) and DIGEST_RE.fullmatch(p) for p in parents)
            and len(set(parents)) == len(parents)):  # fmt: skip
        raise SelectionError("parents are distinct sha256: variant ids")
    for name, pattern in (("loop", LOOP_RE), ("plan_sha256", HEX_RE),
                          ("selector_artifact", DIGEST_RE)):  # fmt: skip
        value = claim[name]
        if value is not None and not (isinstance(value, str) and pattern.fullmatch(value)):
            raise SelectionError(f"{name} is null or {pattern.pattern}")
    if claim["generation"] is not None and not isinstance(claim["generation"], str):
        raise SelectionError("generation is null or text")
    if not isinstance(claim["stages"], list) or not isinstance(claim["candidates"], list):
        raise SelectionError("stages and candidates are lists")
    stages = [_stage(s) for s in claim["stages"]]
    names = {s["name"] for s in stages}
    if len(names) != len(stages):
        raise SelectionError("stage names are distinct")
    rows = [_candidate(c, names) for c in claim["candidates"]]
    if not rows or len(rows) > MAX_CANDIDATES:
        raise SelectionError(f"a selection records 1 to {MAX_CANDIDATES} candidates")
    if len({r["variant"] for r in rows}) != len(rows):
        raise SelectionError("a candidate is recorded once per selection")
    segment = claim["rejects_segment"]
    if segment is not None and not (
        isinstance(segment, dict) and set(segment) == {"root", "count"}
        and isinstance(segment["root"], str) and HEX_RE.fullmatch(segment["root"])
        and type(segment["count"]) is int and segment["count"] > 0
    ):  # fmt: skip
        raise SelectionError("rejects_segment is null or {root: 64 hex, count: N > 0}")
    return claim


def log_note(ident: str) -> str:
    return f"lineage select {ident}"


def log(base: Path, ident: str) -> int:
    """Log the record in the op log: its position orders it, not its claimed time."""
    from opentine.repository import _oplog

    entry = _oplog._Op("tine lineage select", None)
    entry.note = log_note(ident)
    return _oplog.record(base, entry, [])


def positions(base: Path | None) -> dict[str, int]:
    """``{selection id: op log index}`` of the logged records (none without a log)."""
    from opentine import _json_shallow
    from opentine.repository import _oplog, _tlog_note

    try:
        entries = _tlog_note.verify_log(_oplog.log_root(Path(base)), _oplog.ORIGIN)
    except Exception:  # noqa: BLE001 - no or no readable op log: nothing is ordered by it
        return {}
    out: dict[str, int] = {}
    for index, raw in enumerate(entries):
        try:
            note = _json_shallow.loads(raw.decode("utf-8")).get("note")
        except (UnicodeDecodeError, ValueError, RecursionError, AttributeError):
            continue
        if isinstance(note, str) and note.startswith("lineage select "):
            out.setdefault(note.removeprefix("lineage select "), index)
    return out


def in_log_order(rows: list[dict[str, Any]], base: Path | None) -> list[dict[str, Any]]:
    """*rows* by op log position; records the log does not hold follow, by id.
    The signer's ``signed_at`` is a claim and orders nothing."""
    where = positions(base) if base is not None else {}
    return sorted(rows, key=lambda r: (where.get(r["id"], 1 << 62), r["id"]))


def selection_id(claim: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(claim)).hexdigest()


def record(key: Any, *, run: str, body: dict[str, Any], store: Path, parents: list[str] = (),
           generation: str | None = None, loop: str | None = None,
           plan_sha256: str | None = None, selector_artifact: str | None = None,
           repo_path: Path | None = None, at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Sign and file a selection record; *body* holds ``candidates``, ``stages`` and
    optionally ``rejects_segment``. A pinned optimizer key may not sign one."""
    from opentine._utc import now
    from opentine.attest_signing import sign_attestation
    from opentine.promotion import _who

    if not isinstance(body, dict) or set(body) - {"candidates", "stages", "rejects_segment"}:
        raise SelectionError("the candidates file is {candidates, stages, rejects_segment}")
    claim = {"convention": CONVENTION, "selection_run": run, "parents": list(parents),
             "generation": generation, "loop": loop, "plan_sha256": plan_sha256,
             "selector_artifact": selector_artifact, "stages": body.get("stages", []),
             "candidates": body.get("candidates"),
             "rejects_segment": body.get("rejects_segment")}  # fmt: skip
    check_claim(claim)
    who = _who(key)
    if repo_path is not None:
        from opentine._key_roles_pin import resolve

        held = resolve(Path(repo_path) / ".tine").get("roles") or {}
        if who in set(held.get("optimizer", [])):
            raise SelectionError(f"{who} is a pinned optimizer key: it may not sign selections")
    payload = {"claim": claim, "evidence_ids": [], "signer": who, "target_id": run}
    signed_doc = {**payload, "signature": sign_attestation(
        payload, key, algorithm="ed25519", signed_at=at or now())}  # fmt: skip
    ident = selection_id(claim)
    path = Path(store) / "selections" / f"{ident}.json"
    _safe_write.make_dir(path.parent)
    if not path.is_file():
        _safe_write.write_bytes(
            path, (json.dumps(signed_doc, indent=2, sort_keys=True) + "\n").encode()
        )
        if repo_path is not None and (Path(repo_path) / ".tine").is_dir():
            log(Path(repo_path) / ".tine", ident)
    rejected = sum(1 for c in claim["candidates"] if c["verdict"] == "rejected")
    segment = claim["rejects_segment"]
    return {"selection": ident, "record": path.as_posix(),
            "candidates": len(claim["candidates"]) + (segment["count"] if segment else 0),
            "rejected": rejected + (segment["count"] if segment else 0)}  # fmt: skip


def opened(files: dict[str, bytes]) -> list[dict[str, Any]]:
    """Every intact selection record: ``{id, signer, signed_at, claim}``, by id
    (:func:`in_log_order` orders them).

    A record that does not parse, verify, or follow the convention, or is filed
    under another name than its claim's digest, is left out.
    """
    out = []
    for path, raw in sorted(files.items()):
        if not (path.startswith("selections/") and path.endswith(".json")):
            continue
        try:
            doc = loads(raw)
            claim = check_claim(doc.get("claim") if isinstance(doc, dict) else None)
        except (ValueError, RecursionError, UnicodeDecodeError):
            continue
        if path != f"selections/{selection_id(claim)}.json" or not signed(doc):
            continue
        when = doc["signature"].get("signed_at", "")
        out.append({"id": selection_id(claim), "signer": doc["signer"], "signed_at": when,
                    "claim": claim})  # fmt: skip
    return sorted(out, key=lambda r: r["id"])


__all__ = ["CONVENTION", "SelectionError", "check_claim", "in_log_order", "log", "log_note",
           "opened", "positions", "record", "selection_id"]  # fmt: skip
