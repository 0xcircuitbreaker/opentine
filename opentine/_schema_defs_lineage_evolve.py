"""JSON Schema for ``tine lineage import|snapshot|resume-check --json`` and the shapes
behind them (0.98, experimental).

CLI outputs and claim conventions, not object kinds: a program DB
(``opentine-program-db/1``) is what an optimizer adapter yields, and a
checkpoint snapshot is an existing attestation whose claim follows
``opentine.lineage.checkpoint`` (docs/LINEAGE.md).
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import BOOL, INT, STR, closed, doc, opt

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_HEAD = {"schema": {"const": "tine-cli-lineage/1"}}
_COUNT = opt({"type": "integer", "minimum": 0})
_PROGRAM = closed(
    ["id", "code_sha256", "parents", "generation", "island", "scores", "status", "reason"],
    {"id": STR, "code_sha256": _HEX, "parents": {"type": "array", "items": STR},
     "generation": _COUNT, "island": _COUNT,
     "scores": {"type": "object", "additionalProperties": STR},
     "status": {"enum": ["accepted", "rejected"]}, "reason": STR},
)  # fmt: skip
PROGRAM_DB = closed(["framework", "framework_version", "checkpoint", "programs"], {
    "framework": STR, "framework_version": STR, "checkpoint": STR,
    "programs": {"type": "array", "minItems": 1, "items": _PROGRAM}})  # fmt: skip
_CHECKPOINT = closed(["convention", "run", "db_sha256", "db"], {
    "convention": {"const": "opentine.lineage.checkpoint"},
    "run": {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"},
    "db_sha256": _HEX, "db": {"$ref": "opentine-program-db-1.schema.json"}})  # fmt: skip
_CODES = (
    "program-added",
    "program-removed",
    "code-altered",
    "parent-altered",
    "generation-altered",
    "island-altered",
    "score-altered",
    "status-altered",
    "format-changed",
    "snapshot-missing",
    "snapshot-untrusted",
    "snapshot-ambiguous",
)
_FINDING = closed(
    ["code", "program", "detail"],
    {"code": {"enum": [f"resume.{c}" for c in _CODES]}, "program": STR, "detail": STR},
)
_IMPORT = closed(["command", "schema", "ok", "framework", "framework_version", "checkpoint",
                  "db_sha256", "programs", "rejected", "variants", "selections", "snapshot"], {
    **_HEAD, "command": {"const": "lineage import"}, "ok": {"const": True}, "framework": STR,
    "framework_version": STR, "checkpoint": STR, "db_sha256": _HEX, "programs": INT,
    "rejected": INT, "variants": {"type": "array", "items": _SHA},
    "selections": {"type": "array", "items": _HEX}, "snapshot": opt(_HEX)})  # fmt: skip
_SNAPSHOT = closed(["command", "schema", "ok", "snapshot", "record", "signer", "framework",
                    "checkpoint", "programs"], {
    **_HEAD, "command": {"const": "lineage snapshot"}, "ok": {"const": True}, "snapshot": _HEX,
    "record": STR, "signer": STR, "framework": STR, "checkpoint": STR,
    "programs": INT})  # fmt: skip
_RESUME = closed(["command", "schema", "ok", "framework", "checkpoint", "db_sha256", "programs",
                  "snapshot", "findings"], {
    **_HEAD, "command": {"const": "lineage resume-check"}, "ok": BOOL, "framework": STR,
    "checkpoint": STR, "db_sha256": _HEX, "programs": INT, "snapshot": opt(_HEX),
    "findings": {"type": "array", "items": _FINDING}})  # fmt: skip
OUTPUTS = [_IMPORT, _SNAPSHOT, _RESUME]

SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-program-db-1": doc("opentine-program-db-1", "Normalized optimizer program DB",
        "What an optimizer adapter (0.98, experimental) yields from a framework checkpoint: "
        "every program with its code digest, parent program ids, generation, island, numeric "
        "scores as exact decimal text, and whether the framework kept it (`accepted`) or "
        "dropped it (`rejected`, with its reason). Programs sort by id; `framework_version` "
        "names the checkpoint layout the adapter pins.", PROGRAM_DB),
    "opentine-lineage-checkpoint-1": doc("opentine-lineage-checkpoint-1",
        "opentine.lineage.checkpoint claim",
        "The claim of an attestation signing an optimizer program DB at a checkpoint (0.98): "
        "the optimizer run, the DB and the sha256 of its JCS. Only a pinned runner key that is "
        "not an optimizer key is trusted to sign it; `tine lineage resume-check` refuses a "
        "checkpoint that differs from it.", _CHECKPOINT),
}  # fmt: skip

__all__ = ["OUTPUTS", "PROGRAM_DB", "SCHEMAS"]
