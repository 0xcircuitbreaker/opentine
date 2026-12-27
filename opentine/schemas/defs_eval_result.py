"""JSON Schemas for eval results and the significance block of ``tine eval compare``.

``opentine-eval-result-1`` (an eval folder's ``result.json``) and
``opentine-eval-run-result-1`` (held on each scored run) are claim conventions on the
existing ``attestation`` kind (docs/EVALS-PROMOTION.md), not object kinds.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, FPR, INT, STR, closed, doc, opt

_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_SCORE = {"type": "string", "pattern": "^(0|1|0\\.[0-9]*[1-9])$"}
_DEC = {"type": "string", "pattern": "^-?[0-9]+\\.[0-9]{6}$"}
_COUNTS = {"exact": INT, "contained": INT, "tool_input": INT}
_SHARED = {"result": FPR, "eval": FPR, "dataset": FPR, "scorer": STR, "scorer_version": STR,
           "threshold": _SCORE, "verdicts_sha256": _HEX, "created_at": STR}  # fmt: skip
RESULT = closed(["schema", *_SHARED, "coverage_sha256", "outputs", "runs"], {
    "schema": {"const": "opentine.eval-result/1"}, **_SHARED, "coverage_sha256": _HEX,
    "outputs": {"type": "array", "items": closed(["item", "run", "output"], {
        "item": STR, "run": STR, "output": FPR})},
    "runs": {"type": "array", "items": closed(["name", "run", *_COUNTS, "unchecked"], {
        "name": STR, "run": STR, **_COUNTS, "unchecked": INT})}})  # fmt: skip
RUN_RESULT = closed(
    ["schema", *_SHARED, "run", "items", "passed", "mean_score", *_COUNTS, "experimental"], {
        "schema": {"const": "opentine.eval-run-result/1"}, **_SHARED,
        "run": {"type": "string", "pattern": "^run:sha256:[0-9a-f]{64}$"}, "items": INT,
        "passed": INT, "mean_score": _DEC, **_COUNTS, "experimental": BOOL})  # fmt: skip
_REASON = opt({"enum": ["eval-not-verified", "no-shared-items", "not-comparable",
                        "coverage-missing", "clusters-differ", "items-differ",
                        "sample-too-small", "interval-unresolved", "not-significant"]})  # fmt: skip
_CALL = closed(["delta", "test", "interval", "ci", "p_value", "significant", "reason"], {
    "delta": _DEC, "test": {"enum": ["mcnemar-exact", "permutation", "paired-z"]},
    "interval": {"enum": ["newcombe", "paired-bootstrap", "normal"]},
    "ci": opt({"type": "array", "items": _DEC, "minItems": 2, "maxItems": 2}),
    "p_value": _DEC, "significant": BOOL, "reason": _REASON,
    "discordant": closed(["lost", "gained"], {"lost": INT, "gained": INT})})  # fmt: skip
SIGNIFICANCE = closed(["convention", "n", "min_n", "unit", "alpha", "seed", "resamples",
                       "metrics", "significant", "reason"], {
    "convention": {"const": "opentine.eval-significance/1"}, "n": INT, "min_n": INT,
    "unit": {"enum": ["item", "cluster"]}, "alpha": STR, "seed": INT, "resamples": INT,
    "metrics": closed([], {"score": _CALL, "pass_rate": _CALL}),
    "significant": {"type": "array", "items": {"enum": ["score", "pass_rate"]}},
    "unpaired": closed(["a", "b"], {"a": INT, "b": INT}), "reason": _REASON})  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "opentine-eval-result-1": doc("opentine-eval-result-1", "opentine.eval-result/1",
        "The claim of an eval folder's result.json: the result id over the eval, the verdicts "
        "and every scored output with the run it came from, and how each run's outputs were "
        "checked. A claim convention on an attestation, not an object kind.", RESULT),
    "opentine-eval-run-result-1": doc("opentine-eval-run-result-1",
        "opentine.eval-run-result/1",
        "The claim an eval leaves on each stored run it scored: the result id, the scores of "
        "that run's items, how its outputs were found in it and whether the run was an "
        "experiment. A claim convention on an attestation, not an object kind.", RUN_RESULT),
}  # fmt: skip

__all__ = ["RESULT", "RUN_RESULT", "SCHEMAS", "SIGNIFICANCE"]
