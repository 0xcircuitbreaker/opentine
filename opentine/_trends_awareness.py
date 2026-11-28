"""The evaluation-awareness rate in the ``tracks`` block of ``tine trends`` (0.93).

The rate per generation comes only from :func:`opentine._awareness_report.series`
(signed reports by a pinned auditor or policy key, latest per generation in op
log order). A report names its generation as free text; it is placed on lineage
generation ``N`` when the name is ``N`` or ``gen-N``. Every lineage generation
without such a report is ``missing`` with no value (nothing is interpolated);
reports whose name matches no lineage generation are listed in ``unmatched``.
No repository or no verifiable op log gives an all-missing series.
"""

from __future__ import annotations

import re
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


__all__ = ["block", "reports"]
