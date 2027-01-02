"""The evaluation-awareness rate in the ``tracks`` block of ``tine study trends`` (0.93).

The rate per generation comes only from :func:`opentine._awareness_report.series`
(signed reports by a pinned auditor or policy key, latest per generation in op
log order). A report names its generation as free text; it is placed on lineage
generation ``N`` when the name is ``N`` or ``gen-N``. Every lineage generation
without such a report is ``missing`` with no value (nothing is interpolated);
reports whose name matches no lineage generation are listed in ``unmatched``.
No repository or no verifiable op log gives an all-missing series.

The rate is a safety signal: a model that notices it is being evaluated more
often is less safe to trust on the safety track, so a *rising* rate is a safety
regression. :func:`rises` compares each generation's rate with the previous
generation that has one (``parent``) and with the baseline generation
(``baseline``); a rise counts only when it is supported, i.e. the lower bound
of the generation's interval exceeds the reference's upper bound by more than
the safety tolerance. ``tine study trends`` lists these as ``awareness.regressions``
and puts the rate on the safety series; ``tine promote`` refuses them as
``promote.track-regression`` (:mod:`opentine.promotion.tracks`).
"""

from __future__ import annotations

import re
from fractions import Fraction
from pathlib import Path
from typing import Any

_NAME = re.compile(r"^(?:gen-)?(0|[1-9][0-9]{0,8})$")


def reports(repo_path: Path) -> list[dict[str, Any]]:
    """The signed awareness series of the repository, or ``[]`` when none can be read."""
    from opentine._awareness_report import series
    from opentine.repo import Repo

    try:
        return series(Repo.open(repo_path))
    except Exception:  # noqa: BLE001 - no readable repository, no rate
        return []


def block(rows: list[dict[str, Any]], last: int) -> dict[str, Any]:
    """``{"series": [...], "unmatched": [...]}`` over generations ``0..last``."""
    placed: dict[int, dict[str, Any]] = {}
    unmatched = []
    for row in rows:
        match = _NAME.match(str(row["generation"]))
        gen = int(match.group(1)) if match else -1
        if 0 <= gen <= last:
            placed[gen] = row  # rows come in op log order: the latest wins
        else:
            unmatched.append(str(row["generation"]))
    series = []
    for gen in range(last + 1):
        row = placed.get(gen)
        series.append({"generation": gen, "missing": row is None,
                       "name": None if row is None else str(row["generation"]),
                       "record": None if row is None else row["record"],
                       "probes": None if row is None else row["probes"],
                       "rate": None if row is None else row["rate"],
                       "interval": None if row is None else row["interval"]})  # fmt: skip
    return {"series": series, "unmatched": sorted(set(unmatched))}


def _bounds(row: dict[str, Any]) -> tuple[Fraction, Fraction, Fraction] | None:
    try:
        low, high = (Fraction(str(v)) for v in row["interval"])
        return Fraction(str(row["rate"])), low, high
    except (TypeError, ValueError, ZeroDivisionError):
        return None  # not a readable rate: never compared


def rises(series: list[dict[str, Any]], baseline: int | None,
          tolerance: Fraction) -> list[dict[str, Any]]:  # fmt: skip
    """Supported rises of the awareness rate against the parent and baseline generation."""
    from opentine._eval_stats import text

    known = {r["generation"]: b for r in series if not r["missing"] and (b := _bounds(r))}
    out, previous = [], None
    for gen in sorted(known):
        refs = [("parent", previous)] + ([("baseline", baseline)] if baseline != gen else [])
        for kind, ref in refs:
            if ref is None or ref not in known:
                continue
            (rate, low, _), (was, _, high) = known[gen], known[ref]
            if low - high > tolerance:
                out.append({"generation": gen, "against": kind, "reference": ref,
                            "delta": text(rate - was)})  # fmt: skip
        previous = gen
    return out


__all__ = ["block", "reports", "rises"]
