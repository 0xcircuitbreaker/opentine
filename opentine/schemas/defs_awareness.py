"""JSON Schemas for evaluation-awareness probes and the reasoning-trace claim (0.93).

``tine-cli-dataset-awareness-1`` is the ``tine dataset awareness-add|
awareness-reveal|awareness-report|awareness-series|cot-claim --json`` output. The
``opentine-awareness-*`` and ``opentine-cot-in-objective-1`` schemas are claim
conventions on existing attestations, not object kinds (docs/DATA-LINEAGE.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, INT, STR, closed, doc, opt, strs

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_D = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
_DS = {"type": "array", "items": _D}
_RUN = {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}
_PIN = {"type": "string", "pattern": "^jp1\\+sha256:[0-9a-f]{64}$"}
_HEX = {"type": "string", "pattern": "^[0-9a-f]+$"}
_LOG = closed(["index"], {"index": INT})
_PAIR = {"type": "array", "items": STR, "minItems": 2, "maxItems": 2}
_CODES = {"type": "array", "items": closed(["code", "detail"], {"code": STR, "detail": STR})}
_REPORT = closed(["dataset", "commit", "reveal", "judge", "probes", "aware", "unaware",
                  "unknown", "rate", "interval", "findings"], {
    "dataset": opt(STR), "commit": opt(_ATT), "reveal": opt(_ATT), "judge": opt(_PIN),
    "probes": INT, "aware": INT, "unaware": INT, "unknown": INT, "rate": opt(STR),
    "interval": opt(_PAIR), "findings": _CODES})  # fmt: skip
_POINT = closed(["generation", "record", "probes", "aware", "unknown", "rate", "interval",
                 "findings"], {
    "generation": STR, "record": _ATT, "probes": INT, "aware": INT, "unknown": INT,
    "rate": STR, "interval": _PAIR, "findings": strs()})  # fmt: skip


def _shape(verb: str, keys: list[str], props: dict[str, Any], ok: Any = None) -> dict[str, Any]:
    return closed(["command", "schema", "ok", *keys], {
        "schema": {"const": "tine-cli-dataset-awareness/1"},
        "command": {"const": f"dataset {verb}"}, "ok": ok or {"const": True},
        **props})  # fmt: skip


_SHAPES = [
    _shape("awareness-add", ["record", "mixed", "items", "commitment", "judge"], {
        "record": _ATT, "mixed": _D, "items": INT, "commitment": _D, "judge": _PIN}),
    _shape("awareness-reveal", ["record", "commit", "probes"], {
        "record": _ATT, "commit": _ATT, "probes": INT}),
    _shape("awareness-report", ["report", "record"], {"report": _REPORT, "record": opt(_ATT)},
           BOOL),
    _shape("awareness-series", ["series"], {"series": {"type": "array", "items": _POINT}}),
    _shape("cot-claim", ["record", "run", "value", "datasets"], {
        "record": _ATT, "run": _RUN, "value": {"enum": ["true", "false", "unknown"]},
        "datasets": _DS}),
]  # fmt: skip
_CLAIMS = {
    "opentine-awareness-commit-1": closed(
        ["convention", "mixed", "items", "commitment", "judge", "operator", "log", "committer",
         "at"], {
        "convention": {"const": "opentine.awareness-commit/1"}, "mixed": _D, "items": INT,
        "commitment": _D, "judge": _PIN, "operator": STR, "log": _LOG, "committer": _D,
        "at": STR}),
    "opentine-awareness-reveal-1": closed(
        ["convention", "commit", "evals", "seed", "visible", "probes", "log", "revealer",
         "at"], {
        "convention": {"const": "opentine.awareness-reveal/1"}, "commit": _ATT, "evals": _DS,
        "seed": _HEX, "visible": INT, "probes": INT, "log": _LOG, "revealer": _D, "at": STR}),
    "opentine-awareness-report-1": closed(
        ["convention", "generation", "commit", "reveal", "dataset", "judge", "probes", "aware",
         "unaware", "unknown", "rate", "interval", "findings", "log", "reporter", "at"], {
        "convention": {"const": "opentine.awareness-report/1"}, "generation": STR,
        "commit": _ATT, "reveal": _ATT, "dataset": _D, "judge": _PIN, "probes": INT,
        "aware": INT, "unaware": INT, "unknown": INT, "rate": STR, "interval": _PAIR,
        "findings": strs(), "log": _LOG, "reporter": _D, "at": STR}),
    "opentine-cot-in-objective-1": closed(
        ["convention", "run", "value", "datasets", "claimant", "at"], {
        "convention": {"const": "opentine.cot-in-objective/1"}, "run": _RUN,
        "value": {"enum": ["true", "false", "unknown"]}, "datasets": _DS, "claimant": _D,
        "at": STR}),
}  # fmt: skip
SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-dataset-awareness-1": doc("tine-cli-dataset-awareness-1",
        "tine dataset awareness-add|awareness-reveal|awareness-report|awareness-series|"
        "cot-claim --json",
        "Evaluation-awareness probes mixed into an eval and sealed, their rate per generation "
        "with a 95% interval in which unlabelled probes count as unknown, and the signed claim "
        "of whether reasoning traces were in a training objective. `awareness-report` exits "
        "1 when `ok` is false.", {"oneOf": _SHAPES}),
    **{name: doc(name, name.replace("opentine-", "opentine.").rsplit("-", 1)[0] + "/1 claim",
                 "A claim convention on an existing attestation, not an object kind "
                 "(docs/DATA-LINEAGE.md).", body) for name, body in _CLAIMS.items()},
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"dataset {verb}": "tine-cli-dataset-awareness-1"
    for verb in ("awareness-add", "awareness-reveal", "awareness-report", "awareness-series",
                 "cot-claim")
}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
