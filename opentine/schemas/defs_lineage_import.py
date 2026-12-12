"""JSON Schemas for optimizer imports and checkpoints (0.98, experimental).

``opentine-lineage-import-1`` and ``opentine-lineage-checkpoint-1`` are the
claims of attestations under the ``opentine.lineage.import`` and
``opentine.lineage.checkpoint`` conventions (docs/OPTIMIZER-ADAPTERS.md), not
object kinds. ``tine-cli-lineage-import-1`` is the ``tine lineage
import|checkpoint|resume-check --json`` output.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, FPR, INT, STR, closed, doc, opt

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_SHA = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_RUN = {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}
_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_FILE = closed(["path", "sha256", "size"], {"path": STR, "sha256": _HEX, "size": INT})
_FILES = {"type": "array", "items": _FILE}
_SCORES = {"type": "object", "additionalProperties": STR}
_CANDIDATE = closed(["id", "variant", "parents", "scores"], {
    "id": STR, "variant": _SHA, "parents": {"type": "array", "items": _SHA},
    "scores": _SCORES})  # fmt: skip
_IMPORT_CLAIM = closed(
    ["convention", "adapter", "pinned", "experimental", "framework_version", "source_run_id",
     "run", "files", "candidates", "selection", "unrecorded_rejects"],
    {"convention": {"const": "opentine.lineage.import"}, "adapter": STR, "pinned": STR,
     "experimental": {"const": True}, "framework_version": opt(STR), "source_run_id": STR,
     "run": _RUN, "files": _FILES, "candidates": {"type": "array", "items": _CANDIDATE},
     "selection": _HEX, "unrecorded_rejects": INT})  # fmt: skip
_CHECKPOINT_CLAIM = closed(
    ["convention", "adapter", "pinned", "source_run_id", "run", "seq", "previous", "label",
     "files"],
    {"convention": {"const": "opentine.lineage.checkpoint"}, "adapter": STR, "pinned": STR,
     "source_run_id": STR, "run": _RUN, "seq": {"type": "integer", "minimum": 1},
     "previous": opt(_ATT), "label": opt(STR), "files": _FILES})  # fmt: skip
_HEAD = {
    "command": {"enum": ["lineage import", "lineage checkpoint", "lineage resume-check"]},
    "schema": {"const": "tine-cli-lineage-import/1"},
    "experimental": {"const": True},
}
_FINDING = closed(["code", "detail"], {"code": {"pattern": "^(lineage|resume)\\.[a-z-]+$"},
                                       "detail": STR})  # fmt: skip
_ADVICE = closed(["code", "detail"], {"code": {"pattern": "^advisory:lineage\\.[a-z-]+$"},
                                      "detail": STR})  # fmt: skip
_REFUSED = closed(
    ["command", "schema", "experimental", "ok", "findings"],
    {**_HEAD, "ok": {"const": False}, "findings": {"type": "array", "items": _FINDING}},
)
_IMPORTED = closed(
    ["command", "schema", "experimental", "ok", "duplicate", "import", "selection", "variants",
     "candidates", "rejected", "source_run_id", "advisories"],
    {**_HEAD, "ok": {"const": True}, "duplicate": BOOL, "import": _ATT, "selection": _HEX,
     "variants": INT, "candidates": INT, "rejected": INT, "source_run_id": STR,
     "advisories": {"type": "array", "items": _ADVICE}})  # fmt: skip
_TAKEN = closed(
    ["command", "schema", "experimental", "ok", "checkpoint", "seq", "previous",
     "source_run_id", "files", "signer"],
    {**_HEAD, "ok": {"const": True}, "checkpoint": _ATT, "seq": INT, "previous": opt(_ATT),
     "source_run_id": STR, "files": INT, "signer": FPR})  # fmt: skip
_CHECKED = closed(
    ["command", "schema", "experimental", "ok", "checkpoint", "seq", "signer", "source_run_id",
     "files", "findings"],
    {**_HEAD, "ok": BOOL, "checkpoint": opt(_ATT), "seq": opt(INT), "signer": opt(FPR),
     "source_run_id": opt(STR), "files": INT,
     "findings": {"type": "array", "items": _FINDING}})  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-lineage-import-1": doc("opentine-lineage-import-1",
        "opentine.lineage.import claim",
        "The claim of an attestation on an optimizer run recording one experimental import "
        "(0.98): the adapter and the framework release it is written against, the source "
        "run, every state file's sha256, each candidate's variant, parents and "
        "optimizer-reported scores (decimal strings, not signed evals), the selection record "
        "and the count of rejects the framework kept no content for.",
        _IMPORT_CLAIM),
    "opentine-lineage-checkpoint-1": doc("opentine-lineage-checkpoint-1",
        "opentine.lineage.checkpoint claim",
        "The claim of an attestation on an optimizer run snapshotting its saved state "
        "(0.98): every state file's path, sha256 and size, chained to the previous "
        "checkpoint of the run (seq 1 names none) and signed by one key.",
        _CHECKPOINT_CLAIM),
    "tine-cli-lineage-import-1": doc("tine-cli-lineage-import-1",
        "tine lineage import|checkpoint|resume-check --json",
        "Experimental optimizer adapters (0.98). `import` names the held import record, the "
        "selection record, the variants and candidates it recorded and whether the same "
        "state was already imported (`duplicate`); `checkpoint` names the held checkpoint, "
        "its sequence number and the previous one; `resume-check` compares the run "
        "directory with the newest checkpoint and is `ok` only with no `resume.*` finding. "
        "A refusal is `ok: false` with `lineage.*` or `resume.*` findings (exit 1); these "
        "codes are command-level.",
        {"oneOf": [_IMPORTED, _TAKEN, _CHECKED, _REFUSED]}),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"lineage {verb}": "tine-cli-lineage-import-1"
    for verb in ("import", "checkpoint", "resume-check")
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
