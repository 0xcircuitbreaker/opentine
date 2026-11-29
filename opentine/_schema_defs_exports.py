"""JSON Schemas for the standard exports (0.95).

``tine-cli-exports-1`` is the ``tine exports slsa|test-result|svr|upstream
--json`` output. ``opentine-upstream-pin-1`` is a claim convention on an
existing attestation, not an object kind (docs/EXPORTS.md). The exported
statements themselves follow their published external predicate formats.
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import BOOL, FPR, INT, STR, TIME, closed, doc, opt, strs

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_SUBJECT = closed(["name", "digest"], {"name": STR, "digest": closed(["sha256"], {
    "sha256": _HEX})})  # fmt: skip
_CLAIM = closed(
    ["convention", "role", "name", "subject_sha256", "provenance_sha256", "policy_sha256",
     "status", "finding", "required", "builder", "source_repo", "at"], {
        "convention": {"const": "opentine.upstream-pin/1"},
        "role": {"enum": ["grader", "harness", "scorer"]}, "name": STR,
        "subject_sha256": _HEX, "provenance_sha256": opt(_HEX), "policy_sha256": opt(_HEX),
        "status": {"enum": ["verified", "unverified"]}, "finding": opt(STR),
        "required": BOOL, "builder": opt(STR), "source_repo": opt(STR), "at": TIME})  # fmt: skip
_HEAD = {"schema": {"const": "tine-cli-exports/1"}, "ok": {"const": True}}
_SIGNED = {"enum": ["exports slsa", "exports test-result", "exports svr"]}
_SHAPES = [
    closed(["command", "schema", "ok", "signer", "predicate_type", "subject"], {
        **_HEAD, "command": _SIGNED, "signer": FPR, "predicate_type": STR,
        "subject": _SUBJECT, "output": STR, "envelope": STR},
        oneOf=[{"required": ["output"]}, {"required": ["envelope"]}]),
    closed(["command", "schema", "ok", "verified", "signer", "subject"], {
        **_HEAD, "command": _SIGNED, "verified": {"const": True}, "signer": FPR,
        "subject": _SUBJECT, "builder": STR, "dependencies": INT}),
    closed(["command", "schema", "ok", "record", "pin", "advisories"], {
        **_HEAD, "command": {"const": "exports upstream"}, "record": _ATT, "pin": _CLAIM,
        "advisories": strs()}),
    closed(["command", "schema", "ok", "format", "results", "bundles"], {
        **_HEAD, "command": {"enum": ["exports hf-eval-results", "exports eee"]},
        "format": {"enum": ["hf-eval-results", "eee"]}, "results": INT, "bundles": strs(),
        "output": STR}),
    closed(["command", "schema", "ok", "verified", "results"], {
        **_HEAD, "command": {"enum": ["exports hf-eval-results", "exports eee"]},
        "verified": {"const": True}, "results": INT}),
    closed(["command", "schema", "ok", "pins"], {
        **_HEAD, "command": {"const": "exports upstream"},
        "pins": {"type": "array", "items": closed(["record", "signer", "signed", "pin"], {
            "record": _ATT, "signer": opt(STR), "signed": BOOL, "pin": opt(_CLAIM)})}}),
]  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-exports-1": doc("tine-cli-exports-1",
        "tine exports slsa|test-result|svr|upstream --json",
        "`slsa`, `test-result` and `svr` sign an in-toto statement (SLSA provenance v1, "
        "test-result, simple verification result) in a DSSE envelope, or with `--verify` "
        "check one and recompute it from the recorded inputs; `upstream` pins a grader, "
        "harness or scorer with its upstream provenance checked against an owner policy, "
        "or lists the pins; `hf-eval-results` and `eee` write scores each linked to the eval "
        "that proves it, or check such a document.", {"anyOf": _SHAPES}),
    "opentine-upstream-pin-1": doc("opentine-upstream-pin-1", "opentine.upstream-pin/1 claim",
        "A signed pin of a grader, harness or scorer file by digest, with the outcome of "
        "checking its upstream SLSA provenance against an owner policy. A claim convention "
        "on an existing attestation, not an object kind.", _CLAIM),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {f"exports {v}": "tine-cli-exports-1" for v in
                                   ("slsa", "test-result", "svr", "upstream",
                                                "hf-eval-results", "eee")}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
