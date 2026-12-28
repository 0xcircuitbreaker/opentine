"""The verdict rows of an eval folder by item, for ``tine eval compare``."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any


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


__all__ = ["by_item"]
