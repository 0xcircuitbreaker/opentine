"""Eval results held on their runs, in the query index.

``eval_results``: one row per ``opentine.eval-run-result/1`` attestation
(:mod:`opentine._eval_result`): the run it targets, the result id that names the outputs,
the verdicts and the runs of the whole eval, and what this run scored. ``exact`` and
``contained`` and
``tool_input`` count how its outputs were found in the run; ``experimental`` is 1 when the run
was an experiment then.

``signed`` is 1 only when the Ed25519 signature verifies, the payload's ``signer`` names the
key that signed and the claim names the run it is attached to. Under ``--verify`` a row is
``verified`` only for a pinned ``scorer`` that does not hold ``optimizer``.
"""

from __future__ import annotations

from typing import Any

from opentine.query.values import flag as _flag
from opentine.query.values import integer as _int
from opentine.query.values import number as _num
from opentine.query.values import text as _text

COLUMNS: dict[str, tuple[str, ...]] = {
    "eval_results": ("oid", "target", "signer", "signed", "result", "eval", "dataset", "scorer",
                     "scorer_version", "threshold", "items", "passed", "mean_score", "exact",
                     "contained", "tool_input", "experimental", "verdicts_sha256", "created_at"),
}  # fmt: skip
ROLES_FOR = {"eval_results": ("scorer",)}
TABLES = ("eval_results",)


def attestation_rows(oid: str, payload: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    from opentine._eval_result import RUN_RESULT
    from opentine.query.containment import _signed

    claim = payload.get("claim")
    if not isinstance(claim, dict) or claim.get("schema") != RUN_RESULT:
        return {}
    target = _text(payload.get("target_id"))
    row = {"oid": oid, "target": target, "signer": _text(payload.get("signer")),
           "signed": int(bool(_signed(payload)) and claim.get("run") == target),
           **{k: _text(claim.get(k)) for k in ("result", "eval", "dataset", "scorer",
                                               "scorer_version", "verdicts_sha256",
                                               "created_at")},
           **{k: _int(claim.get(k)) for k in ("items", "passed", "exact", "contained",
                                              "tool_input")},
           "threshold": _num(claim.get("threshold")), "mean_score": _num(claim.get("mean_score")),
           "experimental": _flag(claim.get("experimental"))}  # fmt: skip
    return {"eval_results": [row]}


__all__ = ["COLUMNS", "ROLES_FOR", "TABLES", "attestation_rows"]
