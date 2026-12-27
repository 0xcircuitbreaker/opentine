"""Column values for ``tine query`` rows: a JSON value kept only when it has the column's type.

A leaf module, so every ``_query_*`` row builder can share these without importing
:mod:`opentine.query.rows` (which imports their column lists).
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Any


def text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def number(value: Any) -> float | None:
    """A JSON number, or a decimal string, as a float; ``None`` for a bool or anything else."""
    if isinstance(value, int | float):
        return None if isinstance(value, bool) else float(value)
    try:
        return float(Decimal(str(value))) if isinstance(value, str) else None
    except (InvalidOperation, ValueError):
        return None


def integer(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def flag(value: Any) -> int | None:
    return int(value) if isinstance(value, bool) else None


def moment(value: Any) -> float | None:
    """A Unix time; ``None`` when missing. An importer stores 0 for a time its source lacks."""
    return number(value) or None


_CACHE_WRITES = ("cache_write_5m", "cache_write_1h")
_BUCKETS = {"input", "output", "cache_read", *_CACHE_WRITES, "reasoning"}


def tokens(usage: Any, kind: Any = None) -> dict[str, int | None]:
    """The token columns of one step's ``usage``, counted as ``tine cost`` counts them.

    OpenTine's own counters exclude each other and leave out a zero, so
    ``input_tokens`` adds the cache reads and writes to ``input`` and
    ``output_tokens`` adds ``reasoning`` to ``output``. A provider's own names are
    taken as written. A step without usage has none, and neither has a
    ``subagent`` step, whose usage repeats the model calls beneath it.
    """
    usage = usage if isinstance(usage, dict) and kind != "subagent" else {}
    if _BUCKETS & set(usage):
        known = {name: integer(usage.get(name)) or 0 for name in _BUCKETS}
        writes = sum(known[name] for name in _CACHE_WRITES)
        return {"input_tokens": known["input"] + known["cache_read"] + writes,
                "output_tokens": known["output"] + known["reasoning"],
                "cache_read_tokens": known["cache_read"], "cache_write_tokens": writes}  # fmt: skip
    return {"input_tokens": integer(usage.get("input_tokens", usage.get("prompt_tokens"))),
            "output_tokens": integer(usage.get("output_tokens", usage.get("completion_tokens"))),
            "cache_read_tokens": None, "cache_write_tokens": None}  # fmt: skip


__all__ = ["flag", "integer", "moment", "number", "text", "tokens"]
