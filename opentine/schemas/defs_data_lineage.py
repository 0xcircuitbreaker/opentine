"""JSON Schemas for dataset lineage and contradiction probes (0.92).

``tine-cli-dataset-lineage-1`` is the ``tine dataset taint|derive|status|audit|
probe-add|probe-reveal|probe-report --json`` output. The ``opentine-dataset-*``
and ``opentine-probe-*`` schemas are claim conventions on existing
attestations, not object kinds (docs/DATA-LINEAGE.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, STR, closed, doc, opt, strs

_HEAD = {"schema": {"const": "tine-cli-dataset-lineage/1"}}
_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_D = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_RUN = {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}
_AT = {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"}
_HEX = {"type": "string", "pattern": "^[0-9a-f]+$"}
_INTS = {"type": "array", "items": INT}
_SOURCE = {"oneOf": [
    closed(["kind", "id"], {"kind": {"const": "run"}, "id": _RUN}),
    closed(["kind", "digest"], {"kind": {"const": "dataset"}, "digest": _D}),
    closed(["kind", "uri"], {"kind": {"const": "external"}, "uri": STR})]}  # fmt: skip
_CODE = closed(["code", "detail"], {"code": STR, "detail": STR})
_CODES = {"type": "array", "items": _CODE}
_AUDIT_ROW = closed(["record", "verdict", "counts", "why"], {
    "record": _ATT, "verdict": opt(STR), "counts": BOOL, "why": opt(STR)})  # fmt: skip
_STATUS = closed(["digest", "count", "provenance", "derivations", "tainted", "taint",
                  "self_generated", "audits"], {
    "digest": _D, "count": opt(INT), "provenance": {"enum": ["verified", "recorded", "unknown"]},
    "derivations": INT, "tainted": BOOL, "taint": strs(),
    "self_generated": closed(["marked", "runs", "via"], {
        "marked": BOOL, "runs": {"type": "array", "items": _RUN}, "via": strs()}),
    "audits": {"type": "array", "items": _AUDIT_ROW}})  # fmt: skip
_VARIANT = closed(["variant", "tainted", "self_generated", "why"], {
    "variant": _D, "tainted": BOOL, "self_generated": BOOL, "why": strs()})  # fmt: skip
_REPORT = closed(["dataset", "commit", "reveal", "probes", "scored", "passed", "unscored",
                  "rate", "interval", "findings"], {
    "dataset": opt(STR), "commit": opt(_ATT), "reveal": opt(_ATT), "probes": INT,
    "scored": INT, "passed": INT, "unscored": INT, "rate": opt(STR),
    "interval": opt({"type": "array", "items": STR, "minItems": 2, "maxItems": 2}),
    "findings": _CODES})  # fmt: skip


def _shape(verb: str, keys: list[str], props: dict[str, Any], ok: Any = None) -> dict[str, Any]:
    return closed(["command", "schema", "ok", *keys], {
        **_HEAD, "command": {"const": f"dataset {verb}"}, "ok": ok or {"const": True},
        **props})  # fmt: skip


_SHAPES = [
    _shape("taint", ["record", "source"], {"record": _ATT, "source": _SOURCE}),
    _shape("derive", ["record", "op", "output", "count", "inputs", "self_generated"], {
        "record": _ATT, "op": STR, "output": _D, "count": INT,
        "inputs": {"type": "array", "items": _D}, "self_generated": BOOL}),
    _shape("status", ["status", "training", "variants"], {
        "status": _STATUS,
        "training": opt(closed(["refusals", "advisories"], {"refusals": _CODES,
                                                            "advisories": _CODES})),
        "variants": opt({"type": "array", "items": _VARIANT})}, BOOL),
    _shape("audit", ["record", "dataset", "positions", "verdict"], {
        "record": opt(_ATT), "dataset": _D, "positions": _INTS,
        "verdict": opt({"enum": ["pass", "fail"]})}),
    _shape("probe-add", ["record", "mixed", "items", "commitment"], {
        "record": _ATT, "mixed": _D, "items": INT, "commitment": _D}),
    _shape("probe-reveal", ["record", "commit", "probes"], {
        "record": _ATT, "commit": _ATT, "probes": INT}),
    _shape("probe-report", ["report", "record"], {"report": _REPORT, "record": opt(_ATT)},
           BOOL),
]  # fmt: skip
_LOG = closed(["index"], {"index": INT})
_PRINTS = {"type": "array", "items": {"type": "string", "pattern": "^[ct]:[0-9a-f]{32}$"}}
_CLAIMS = {
    "opentine-dataset-taint-1": closed(["convention", "source", "reason", "tainter", "at"], {
        "convention": {"const": "opentine.dataset-taint/1"}, "source": _SOURCE,
        "reason": STR, "tainter": _D, "at": STR, "fingerprints": _PRINTS}),
    "opentine-dataset-derivation-1": closed(
        ["convention", "op", "inputs", "output", "count", "fingerprints", "source",
         "producing_runs", "self_generated", "deriver", "at"], {
        "convention": {"const": "opentine.dataset-derivation/1"},
        "op": {"enum": ["import", "generate", "subset", "reencode", "mix"]},
        "inputs": {"type": "array", "items": _D}, "output": _D, "count": INT,
        "fingerprints": {"type": "array", "items": {"type": "string",
                                                    "pattern": "^[ct]:[0-9a-f]{32}$"}},
        "source": opt(STR), "producing_runs": {"type": "array", "items": _RUN},
        "self_generated": BOOL, "deriver": _D, "at": STR}),
    "opentine-dataset-audit-1": closed(
        ["convention", "dataset", "count", "reveal", "positions", "rejected", "verdict",
         "auditor", "at"], {
        "convention": {"const": "opentine.dataset-audit/1"}, "dataset": _D, "count": INT,
        "reveal": _HEX, "positions": _INTS, "rejected": _INTS,
        "verdict": {"enum": ["pass", "fail"]}, "auditor": _D, "at": STR}),
    "opentine-probe-commit-1": closed(
        ["convention", "visible", "mixed", "items", "commitment", "operator", "log",
         "committer", "at"], {
        "convention": {"const": "opentine.probe-commit/1"}, "visible": _D, "mixed": _D,
        "items": INT, "commitment": _D, "operator": STR, "log": _LOG, "committer": _D,
        "at": STR}),
    "opentine-probe-reveal-1": closed(
        ["convention", "commit", "evals", "seed", "rate", "probes", "log", "revealer", "at"], {
        "convention": {"const": "opentine.probe-reveal/1"}, "commit": _ATT,
        "evals": {"type": "array", "items": _D}, "seed": _HEX,
        "rate": STR, "probes": INT, "log": _LOG, "revealer": _D, "at": STR}),
    "opentine-probe-report-1": closed(
        ["convention", "commit", "reveal", "dataset", "probes", "scored", "passed",
         "unscored", "rate", "interval", "findings", "reporter", "at"], {
        "convention": {"const": "opentine.probe-report/1"}, "commit": _ATT,
        "reveal": opt(_ATT), "dataset": _D, "probes": INT, "scored": INT, "passed": INT,
        "unscored": INT, "rate": opt(STR), "interval": opt({"type": "array", "items": STR}),
        "findings": strs(), "reporter": _D, "at": STR}),
}  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-dataset-lineage-1": doc("tine-cli-dataset-lineage-1",
        "tine dataset taint|derive|status|audit|probe-add|probe-reveal|probe-report --json",
        "Dataset taints from runs, datasets and external sources that stick through "
        "derivations and content; the self-generated mark and its audit; contradiction "
        "probes mixed into an eval at a sealed rate and their answer rate. `status "
        "--for-training` and `probe-report` exit 1 when `ok` is false.",
        {"oneOf": _SHAPES}),
    **{name: doc(name, name.replace("opentine-", "opentine.").rsplit("-", 1)[0] + "/1 claim",
                 "A claim convention on an existing attestation, not an object kind "
                 "(docs/DATA-LINEAGE.md).", body) for name, body in _CLAIMS.items()},
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"dataset {verb}": "tine-cli-dataset-lineage-1"
    for verb in ("taint", "derive", "status", "audit", "probe-add", "probe-reveal",
                 "probe-report")
}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
