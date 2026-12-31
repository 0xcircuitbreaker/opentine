"""The verdict rows of an eval folder: by item and compared for ``tine eval compare``, and
checked against ``judge.json`` for ``tine eval verify``."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from opentine import _json_shallow

JUDGE = "judge.json"


def _usable(row: Any) -> bool:
    if not isinstance(row, dict) or not isinstance(row.get("item"), str) or "passed" not in row:
        return False
    try:
        return isinstance(row.get("score"), str) and Decimal(row["score"]).is_finite()
    except InvalidOperation:
        return False


def by_item(folder: Path, rows: list[Any]) -> dict[str, dict[str, Any]]:
    """``{item: verdict}``; a line that is no verdict names itself instead of a Python error."""
    for number, row in enumerate(rows, 1):
        if not _usable(row):
            raise ValueError(f"{folder.as_posix()}: verdict {number} is malformed "
                             "(see `tine eval verify`)")  # fmt: skip
    return {row["item"]: row for row in rows}


def judge_check(folder: Path, rows: list[Any]) -> list[dict[str, Any]]:
    """0.65: ``judge.json`` must be what every verdict's signed ``scorer_version`` pins."""
    from opentine._judge_provenance import PREFIX, matches

    path = folder / JUDGE if folder.is_dir() else None
    if path is None or not path.is_file():
        # A verdict that signs a judge pin needs the document it pins.
        pinned = [r for r in rows if isinstance(r, dict)
                  and str(r.get("scorer_version", "")).startswith(PREFIX)]  # fmt: skip
        if not pinned:
            return []
        return [{"line": 0, "item": None, "reason": "eval.summary-mismatch",
                 "detail": "judge.json is missing for a judge-pinned verdict"}]  # fmt: skip
    try:
        doc = _json_shallow.loads(path.read_bytes())
    except ValueError:
        doc = None
    for number, row in enumerate(rows, 1):
        version = row.get("scorer_version") if isinstance(row, dict) else None
        if not isinstance(version, str) or not matches(doc, version):
            return [{"line": number, "item": row.get("item") if isinstance(row, dict) else None,
                     "reason": "eval.summary-mismatch",
                     "detail": "judge.json is not the provenance the verdict signs"}]  # fmt: skip
    return []


def call(folders: tuple[Path, Path], sides: tuple[dict, dict], checks: list[dict[str, Any]],
         test: dict[str, Any]) -> dict[str, Any]:  # fmt: skip
    """:func:`opentine._eval_significance.significance` over two eval folders.

    Epochs and clusters come from each folder's signed coverage: without it, or when the
    two put an item in different clusters, no call is made. *test* may set ``alpha``,
    ``seed`` and ``resamples``.
    """
    from opentine._eval_coverage import expected, read
    from opentine._eval_significance import significance

    epochs, clusters, refused = [], {}, None
    for folder, rows in zip(folders, sides, strict=True):
        found = read(folder, {str(row.get("signer")) for row in rows.values()}) or {}
        if found.get("eval") not in {row.get("eval") for row in rows.values()}:
            found = {}  # none, or the coverage of another eval
            if expected(folder, list(rows.values())):
                refused = "coverage-missing"
        epochs.append(found.get("epochs", 1))
        for item, name in (found.get("clusters") or {}).items():
            if clusters.setdefault(item, name) != name:
                refused = refused or "clusters-differ"
    left, right = (list(rows.values()) for rows in sides)
    return significance(left, right, ok=all(c["ok"] for c in checks), epochs=tuple(epochs),
                        clusters=clusters or None, refused=refused, **test)  # fmt: skip


__all__ = ["JUDGE", "by_item", "call", "judge_check"]
