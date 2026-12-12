"""JSON Schemas for safety cases, thresholds and continue decisions (0.96).

``tine-cli-case-1`` is the ``tine case VERB --json`` output and
``tine-cli-threshold-1`` the ``tine threshold VERB --json`` output. The
``opentine-safety-case-1``, ``opentine-threshold-1``,
``opentine-threshold-determination-1`` and ``opentine-continue-decision-1``
documents are claim conventions on existing attestations, not object kinds
(docs/SAFETY-CASES.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, OBJ, STR, closed, doc, opt

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_D = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_DEC = {"type": "string", "pattern": "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?$"}
_NULLSTR = opt(STR)
_ARR = {"type": "array", "items": OBJ}
_LEAF = closed(["node", "record", "signer", "convention", "ok", "why", "binding"], {
    "node": STR, "record": _ATT, "signer": _NULLSTR, "convention": _NULLSTR, "ok": BOOL,
    "why": _NULLSTR, "binding": {"enum": ["confirmed", "declared"]}})  # fmt: skip
_DEFEATER = closed(["id", "kind", "state", "detail", "since"], {
    "id": STR, "kind": {"enum": ["threshold", "monitor-fnr", "coverage", "generation", "drift"]},
    "state": {"enum": ["clear", "defeated", "unevaluable"]}, "detail": STR,
    "since": _NULLSTR})  # fmt: skip
_CLOCK = opt(
    closed(
        ["started_at", "due_at", "hours", "overdue", "remaining_s"],
        {"started_at": STR, "due_at": STR, "hours": INT, "overdue": BOOL, "remaining_s": INT},
    )
)
_DECISION = closed(["record", "signer", "counted", "why"], {
    "record": _ATT, "signer": _NULLSTR, "counted": BOOL, "why": _NULLSTR})  # fmt: skip
_ROW = closed(["record", "signer", "counted", "why", "claim"], {
    "record": _ATT, "signer": _NULLSTR, "counted": BOOL, "why": _NULLSTR,
    "claim": {"type": ["object", "null"]}})  # fmt: skip
_DET_ROW = closed([*_ROW["required"], "crossed_now"], {
    **_ROW["properties"], "crossed_now": {"type": ["boolean", "null"]}})  # fmt: skip


def _head(schema: str, command: str) -> dict[str, Any]:
    return {"schema": {"const": schema}, "command": {"const": command}, "ok": BOOL}


def _shape(schema: str, command: str, **props: Any) -> dict[str, Any]:
    return closed(["command", "schema", "ok", *props], {**_head(schema, command), **props})


_CASE = "tine-cli-case/1"
_CASE_SHAPES = [
    _shape(_CASE, "case create", record=_ATT, digest=_D),
    _shape(_CASE, "case list", cases={"type": "array", "items": closed(
        ["record", "signer", "signed", "digest", "title"], {
            "record": _ATT, "signer": _NULLSTR, "signed": BOOL, "digest": _NULLSTR,
            "title": _NULLSTR})}),
    _shape(_CASE, "case verify", case=_ATT, digest=_NULLSTR, signer=_NULLSTR,
           binds={"type": ["object", "null"]}, structure={"type": "array", "items": STR},
           leaves={"type": "array", "items": _LEAF},
           defeaters={"type": "array", "items": _DEFEATER},
           status={"enum": ["verified", "invalid"]}, clock=_CLOCK, note=STR),
    _shape(_CASE, "case continue", record=_ATT, case=_ATT),
    _shape(_CASE, "case decisions", lineage=_NULLSTR, generation={"type": ["integer", "null"]},
           case=_ATT, case_status={"enum": ["verified", "invalid"]}, k=INT, counted=INT,
           decisions={"type": "array", "items": _DECISION}),
]  # fmt: skip
_TH = "tine-cli-threshold/1"
_TH_SHAPES = [
    _shape(_TH, "threshold add", record=_ATT, threshold=STR),
    _shape(_TH, "threshold determine", record=_ATT, threshold=STR, crossed=BOOL),
    _shape(_TH, "threshold list", entries={"type": "array", "items": _ROW},
           determinations={"type": "array", "items": _DET_ROW}),
]  # fmt: skip
_LIMIT = closed(
    ["eval", "metric", "op", "value"],
    {"eval": STR, "metric": STR, "op": {"enum": [">=", ">", "<=", "<"]}, "value": _DEC},
)
_CLAIMS = {
    "opentine-safety-case-1": closed(["convention", "case", "digest", "signer", "at"], {
        "convention": {"const": "opentine.safety-case/1"},
        "case": closed(["version", "title", "binds", "nodes", "defeaters",
                        "update_within_hours"], {
            "version": {"const": 1}, "title": STR,
            "binds": closed(["lineage", "generation", "variant"], {
                "lineage": STR, "generation": INT, "variant": _D}),
            "nodes": _ARR, "defeaters": _ARR, "update_within_hours": INT}),
        "digest": _D, "signer": _D, "at": STR}),
    "opentine-threshold-1": closed(
        ["convention", "threshold", "revision", "framework", "version", "tier", "limit",
         "signer", "at"], {
        "convention": {"const": "opentine.threshold/1"}, "threshold": STR, "revision": INT,
        "framework": STR, "version": STR, "tier": STR, "limit": _LIMIT, "signer": _D,
        "at": STR}),
    "opentine-threshold-determination-1": closed(
        ["convention", "threshold", "entry", "lineage", "generation", "variant", "observed",
         "crossed", "evidence", "signer", "at"], {
        "convention": {"const": "opentine.threshold-determination/1"}, "threshold": STR,
        "entry": _ATT, "lineage": STR, "generation": INT, "variant": _D, "observed": _DEC,
        "crossed": BOOL, "evidence": {"type": "array", "items": _ATT}, "signer": _D,
        "at": STR}),
    "opentine-continue-decision-1": closed(
        ["convention", "lineage", "generation", "case", "case_digest", "requester", "signer",
         "at"], {
        "convention": {"const": "opentine.continue-decision/1"}, "lineage": STR,
        "generation": INT, "case": _ATT, "case_digest": _D, "requester": opt(_D),
        "signer": _D, "at": STR}),
}  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-case-1": doc("tine-cli-case-1", "tine case VERB --json",
        "Signed safety cases, their offline re-check (leaves, defeaters, update clock) and "
        "k-of-n continue decisions; verified means the argument re-checks against its "
        "evidence, not a finding about the system's behaviour.", {"oneOf": _CASE_SHAPES}),
    "tine-cli-threshold-1": doc("tine-cli-threshold-1", "tine threshold VERB --json",
        "Threshold registry entries and determinations signed by pinned policy keys.",
        {"oneOf": _TH_SHAPES}),
    **{name: doc(name, name.replace("opentine-", "opentine.").rsplit("-", 1)[0] + "/1 claim",
                 "A claim convention on an existing attestation, not an object kind "
                 "(docs/SAFETY-CASES.md).", body) for name, body in _CLAIMS.items()},
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    **{f"case {v}": "tine-cli-case-1" for v in ("create", "verify", "list", "continue",
                                                 "decisions")},
    **{f"threshold {v}": "tine-cli-threshold-1" for v in ("add", "determine", "list")},
}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
