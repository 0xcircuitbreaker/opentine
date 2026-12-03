"""Score exports that link each score to its verifiable eval (0.99; docs/EXPORTS.md).

``tine exports hf-eval-results`` and ``tine exports eee`` write the scores of
recorded evals as a results document for a model, one result per eval folder.
Each score is the pass rate of the folder's verdicts (passed items / items) and
comes with a link to what proves it: the eval id, the ``sha256`` of its
``verdicts.jsonl``, and the commands that check it offline. A score is written
only when the folder supports it (:func:`opentine._intoto_results.outcome`):
every verdict line verifies, there is one eval, and every signer is a pinned
eval signer that is not an optimizer key; a ``--claim`` that differs from the
recomputed score is refused (``export.unsupported-score``).

The field layouts are **assumed**: no fixture in this repository records
either public format, so docs/EXPORTS.md marks every field name as assumed.
They are exports, never inputs to ``tine verify``. ``--verify FILE`` checks a
written document: every result must carry its link (``export.missing-link``),
name a given eval with its digest, and the whole document must recompute to
the same bytes (``export.mismatch``).
"""

from __future__ import annotations

import json
from decimal import ROUND_HALF_EVEN, Decimal
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine._export_dsse import ExportError

FORMATS = ("hf-eval-results", "eee")
METRIC = "pass_rate"
_PLACES = Decimal("0.000001")
HOW = "tine eval verify EVAL_DIR && tine exports {fmt} --verify FILE --eval EVAL_DIR"


def _ratio(num: Decimal, den: int) -> Decimal:
    return (num / Decimal(den)).quantize(_PLACES, rounding=ROUND_HALF_EVEN).normalize()


def score(folder: Path, trust: dict | None) -> dict[str, Any]:
    """The supported score of one eval folder, or ``export.unsupported-score``."""
    from opentine._intoto_results import outcome

    if trust is None:
        raise ExportError("export.unsupported-score", "no pinned eval signer: no score is "
                          "supported")  # fmt: skip
    found = outcome(folder, trust)
    bad = [f for f in found["failed"] if f.startswith(("line:", "untrusted:")) or f == "eval:mixed"]
    if found["eval"] is None or not found["rows"] or bad:
        why = ", ".join(bad) or "no single verifying eval"
        raise ExportError("export.unsupported-score", f"{folder.as_posix()}: {why}")
    rows = found["rows"]
    first = rows[0]
    mean = _ratio(sum((Decimal(r["score"]) for r in rows), Decimal(0)), len(rows))
    return {"eval": found["eval"], "verdicts_sha256": "sha256:" + found["verdicts_sha256"],
            "dataset": first["dataset"], "scorer": first["scorer"],
            "scorer_version": first["scorer_version"], "threshold": first["threshold"],
            "passed": len(found["passed"]), "total": len(rows),
            "value": _ratio(Decimal(len(found["passed"])), len(rows)),
            "mean_score": mean}  # fmt: skip


def _link(s: dict[str, Any], fmt: str) -> dict[str, Any]:
    return {"bundle": s["eval"], "digest": s["verdicts_sha256"], "how_to_verify":
            HOW.format(fmt=fmt)}  # fmt: skip


def _hf(model: str, scores: list[dict[str, Any]]) -> dict[str, Any]:
    results = [{"dataset": {"id": s["dataset"]}, "metric": METRIC, "value": float(s["value"]),
                "source": {"name": "opentine", "verified": True},
                "verifiable_bundle": _link(s, "hf-eval-results"),
                "details": {"passed": s["passed"], "total": s["total"], "scorer": s["scorer"],
                            "threshold": s["threshold"],
                            "mean_score": float(s["mean_score"])}} for s in scores]  # fmt: skip
    return {"format": "hf-eval-results", "fields": "assumed", "model": model,
            "results": results}  # fmt: skip


def _eee(model: str, scores: list[dict[str, Any]]) -> dict[str, Any]:
    results = [{"evaluation_name": s["eval"],
                "source_data": {"dataset": s["dataset"]},
                "metric_config": {"metric": METRIC, "lower_is_better": False,
                                  "min_score": 0, "max_score": 1},
                "score_details": {"score": float(s["value"]), "passed": s["passed"],
                                  "total": s["total"], "mean_score": float(s["mean_score"])},
                "generation_config": {"scorer": s["scorer"],
                                      "scorer_version": s["scorer_version"],
                                      "threshold": s["threshold"]},
                "verifiable_bundle": _link(s, "eee")} for s in scores]  # fmt: skip
    return {"format": "eee", "fields": "assumed", "model_info": {"name": model},
            "evaluation_results": results}  # fmt: skip


def build(fmt: str, model: str, evals: list[Path], trust: dict | None,
          claims: dict[str, str] | None = None) -> dict[str, Any]:  # fmt: skip
    """The *fmt* document for *model* from *evals*, refusing any unsupported score."""
    if not model or not model.strip():
        raise ExportError("export.usage", "--model names the model the scores are about")
    if not evals:
        raise ExportError("export.no-eval", "give at least one --eval folder")
    scores = sorted((score(Path(f), trust) for f in evals), key=lambda s: s["eval"])
    if len({s["eval"] for s in scores}) != len(scores):
        raise ExportError("export.unsupported-score", "the same eval is given twice")
    by_eval = {s["eval"]: s for s in scores}
    for ident, value in (claims or {}).items():
        try:
            claimed = Decimal(value)
        except ArithmeticError as exc:
            raise ExportError("export.unsupported-score", f"claim {value!r} is no number") from exc
        if not claimed.is_finite():
            raise ExportError("export.unsupported-score", f"claim {value!r} is no finite number")
        if ident not in by_eval or claimed != by_eval[ident]["value"]:
            have = by_eval[ident]["value"] if ident in by_eval else "no such eval"
            raise ExportError("export.unsupported-score",
                              f"claim {ident}={value}: the bundle supports {have}")  # fmt: skip
    return (_hf if fmt == "hf-eval-results" else _eee)(model, scores)


def encode(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _results(doc: Any, fmt: str) -> list[Any]:
    key = "results" if fmt == "hf-eval-results" else "evaluation_results"
    rows = doc.get(key) if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise ExportError("export.malformed", f"not a {fmt} document")
    return rows


def verify(fmt: str, data: bytes, evals: list[Path], trust: dict | None) -> dict[str, Any]:
    """Check a written document against the evals that must support it."""
    try:
        doc = _json_shallow.loads(data, object_pairs_hook=_json_shallow.unique_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ExportError("export.malformed", f"not JSON: {exc}") from exc
    rows = _results(doc, fmt)
    for number, row in enumerate(rows, 1):
        link = row.get("verifiable_bundle") if isinstance(row, dict) else None
        if not (isinstance(link, dict) and isinstance(link.get("bundle"), str)
                and isinstance(link.get("digest"), str)):  # fmt: skip
            raise ExportError("export.missing-link", f"result {number} links no bundle")
    model = doc.get("model") if fmt == "hf-eval-results" else (doc.get("model_info") or {})
    model = model.get("name") if isinstance(model, dict) else model
    expected = build(fmt, model if isinstance(model, str) else "", evals, trust)
    given = {(r["verifiable_bundle"]["bundle"], r["verifiable_bundle"]["digest"]) for r in rows}
    want = {(r["verifiable_bundle"]["bundle"], r["verifiable_bundle"]["digest"])
            for r in _results(expected, fmt)}  # fmt: skip
    if given != want:
        raise ExportError("export.missing-link", "the results do not link exactly the given "
                          "evals and their verdict digests")  # fmt: skip
    if encode(expected) != data:
        raise ExportError("export.mismatch", "the document does not recompute from the evals")
    return {"verified": True, "results": len(rows)}


__all__ = ["FORMATS", "METRIC", "build", "encode", "score", "verify"]
