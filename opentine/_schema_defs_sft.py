"""JSON Schemas for the SFT export (0.94).

``tine-cli-dataset-sft-1`` is the ``tine dataset export-sft|verify-sft --json``
output. ``opentine-sft-export-1`` is a claim convention on an existing
attestation, not an object kind (docs/DATASETS.md).
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import BOOL, FPR, INT, NUM, STR, TIME, closed, doc, strs

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_RUN = {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}
_CAT = {"enum": ["tainted", "canary", "holdout", "contaminated", "probe"]}
_EXCLUDED = closed(["run", "reasons"], {"run": _RUN, "reasons": {"type": "array",
                                                                   "items": _CAT}})  # fmt: skip
_FILE = closed(["sha256", "items"], {"sha256": FPR, "items": INT})
_HITS = {"type": "object", "additionalProperties": {
    "type": "object", "additionalProperties": strs()}}  # fmt: skip
_FINDING = closed(["level", "code", "message"], {
    "level": {"enum": ["fail", "advisory"]}, "code": STR, "message": STR})  # fmt: skip
_REPORT = closed(["ok", "findings", "lines", "excluded", "recomputed"], {
    "ok": BOOL, "findings": {"type": "array", "items": _FINDING}, "lines": INT,
    "excluded": INT, "recomputed": {"type": "array", "items": _CAT}})  # fmt: skip
_HEAD = {"schema": {"const": "tine-cli-dataset-sft/1"}}
_SHAPES = [
    closed(["command", "schema", "ok", "record", "dataset_version", "name", "version", "out",
            "manifest", "sft_sha256", "lines", "excluded", "withdrawn"], {
        **_HEAD, "command": {"const": "dataset export-sft"}, "ok": {"const": True},
        "record": _ATT, "dataset_version": _ATT, "name": STR, "version": INT, "out": STR,
        "manifest": STR, "sft_sha256": FPR, "lines": INT,
        "excluded": {"type": "array", "items": _EXCLUDED},
        "withdrawn": {"type": "array", "items": _RUN}}),
    closed(["command", "schema", "ok", "report"], {
        **_HEAD, "command": {"const": "dataset verify-sft"}, "ok": BOOL, "report": _REPORT}),
]  # fmt: skip
_CLAIM = closed(
    ["convention", "dataset_version", "name", "version", "members_digest", "format",
     "sft_sha256", "lines", "kept", "excluded", "withdrawn", "proof", "at"], {
        "convention": {"const": "opentine.sft-export/1"}, "dataset_version": _ATT,
        "name": STR, "version": INT, "members_digest": STR, "format": {"const": "messages/1"},
        "sft_sha256": FPR, "lines": INT,
        "kept": {"type": "array", "items": closed(["run", "line_sha256"], {
            "run": _RUN, "line_sha256": FPR})},
        "excluded": {"type": "array", "items": _EXCLUDED},
        "withdrawn": {"type": "array", "items": _RUN},
        "proof": closed(["threshold", "canary_set", "holdouts", "probe_sets", "hits"], {
            "threshold": NUM, "canary_set": strs(),
            "holdouts": {"type": "array", "items": _FILE},
            "probe_sets": {"type": "array", "items": _FILE}, "hits": _HITS}),
        "at": TIME})  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-dataset-sft-1": doc("tine-cli-dataset-sft-1",
        "tine dataset export-sft|verify-sft --json",
        "`export-sft` writes a verified dataset version as chat-format SFT lines, leaves out "
        "tainted, canary, holdout, contaminated and probe items, and signs a manifest with "
        "the exclusion proof; `verify-sft` checks a manifest and SFT file offline and "
        "recomputes what the reference files given allow.", {"anyOf": _SHAPES}),
    "opentine-sft-export-1": doc("opentine-sft-export-1", "opentine.sft-export/1 claim",
        "A signed SFT export manifest: the SFT file digest, the kept lines, the runs left "
        "out with their reasons and the proof inputs (canary digests, reference file "
        "digests, hits). A claim convention on an existing attestation, not an object kind.",
        _CLAIM),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {f"dataset {v}": "tine-cli-dataset-sft-1" for v in
                                   ("export-sft", "verify-sft")}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
