"""The one reader for Anthropic's ``usage`` block.

The live adapter, ``tine record`` and the importers all count a Claude response
here, so one response gives the same tokens however it was captured.

* **Cache writes.** ``cache_creation`` splits ``cache_creation_input_tokens`` by
  lifetime. A total above its own split keeps the remainder as five-minute writes.
* **Server tools.** ``server_tool_use`` counts calls billed per request, beside
  the tokens. Each becomes a ``requests:<tool>`` dimension, so a card without a
  rate for it gives ``partial``. Web fetch is left out: it has no extra charge.
* **Side calls.** ``iterations`` lists every sampling pass. The top-level counts
  are the sum of the ``message`` passes only: a ``compaction`` pass and an
  ``advisor_message`` pass (which names its own model) are billed on top.
* **Copies.** After an automatic compaction Claude Code can write the last
  response again with zeroed counters beside the original split and iterations.
  Such a copy was already billed, so it counts nothing.

*number* turns one raw field into a count: it may raise (a live response is held
to its wire format) or answer ``None`` for a value it cannot read (an import).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

Number = Callable[[Any, str], int | None]

_TOOL = re.compile(r"([a-z][a-z0-9_]{0,63})_requests")
#: "Web fetch usage has no additional charges beyond standard token costs."
_FREE_TOOLS = frozenset({"web_fetch"})
_SIDE_KINDS = {"compaction": "compaction", "advisor_message": "advisor"}
_MAX_ITERATIONS = 4096
_MAX_TOOLS = 32
_MAX_SAFE_INTEGER = (1 << 53) - 1


@dataclass(frozen=True)
class SideCall:
    """A model pass billed beside the response that reports it."""

    kind: str
    #: The model that ran it, or ``None`` for the response's own model.
    model: str | None
    tokens: dict[str, int]


def _get(source: Any, name: str) -> Any:
    return source.get(name) if isinstance(source, Mapping) else getattr(source, name, None)


def _items(source: Any) -> dict[str, Any]:
    if isinstance(source, Mapping):
        return dict(source)
    dump = getattr(source, "model_dump", None)
    if callable(dump):  # an SDK object: its extra fields are only in the dump
        dumped = dump()
        return dumped if isinstance(dumped, dict) else {}
    return dict(getattr(source, "__dict__", None) or {})


def count(value: Any, name: str = "") -> int | None:
    """A token count, from an int, an integral float, or a decimal string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        # ASCII digits only: str.isdigit() also accepts "²" and other Unicode
        # digits that int() then refuses, which aborted the whole import.
        if not (text.isascii() and text.isdigit() and len(text) <= 16):
            return None
        value = int(text)
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return value if type(value) is int and 0 <= value <= _MAX_SAFE_INTEGER else None


def cache_writes(
    total: Any, five_minutes: Any, one_hour: Any, number: Number = count
) -> tuple[int, int]:
    """``(5-minute, 1-hour)`` write counts from a total and its split, either absent."""
    written = number(total, "cache_creation_input_tokens")
    short = number(five_minutes, "ephemeral_5m_input_tokens") or 0
    long = number(one_hour, "ephemeral_1h_input_tokens") or 0
    if written == 0 and total is not None:  # its own total says nothing was written
        return 0, 0
    return short + max(0, (written or 0) - short - long), long


def _split(raw: Any) -> tuple[Any, Any]:
    creation = _get(raw, "cache_creation")
    return (
        _get(creation, "ephemeral_5m_input_tokens"),
        _get(creation, "ephemeral_1h_input_tokens"),
    )


def _passes(raw: Any) -> list[Any]:
    found = _get(raw, "iterations")
    return list(found[:_MAX_ITERATIONS]) if isinstance(found, (list, tuple)) else []


def _copied(raw: Any, number: Number) -> bool:
    """Zeroed counters beside a split or ``message`` passes that still hold tokens."""
    names = ("input_tokens", "output_tokens", "cache_read_input_tokens")
    if _get(raw, "cache_creation_input_tokens") is None or any(
        number(_get(raw, name), name) for name in (*names, "cache_creation_input_tokens")
    ):
        return False
    return any(number(part, "cache_creation") for part in _split(raw)) or any(
        number(_get(item, name), name)
        for item in _passes(raw)
        if _get(item, "type") == "message"
        for name in names
    )


def _tools(raw: Any, number: Number) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name, value in _items(_get(raw, "server_tool_use")).items():
        found = _TOOL.fullmatch(name) if isinstance(name, str) else None
        if found is None or found[1] in _FREE_TOOLS or len(counts) >= _MAX_TOOLS:
            continue
        if asked := number(value, name):
            counts[f"requests:{found[1]}"] = asked
    return counts


def read_usage(raw: Any, number: Number, *, strict: bool = False) -> dict[str, int]:
    """Exclusive buckets of one usage block, zero buckets dropped."""
    if raw is None or _copied(raw, number):
        return {}
    output = number(_get(raw, "output_tokens"), "output_tokens") or 0
    details = _get(raw, "output_tokens_details")
    reasoning = number(_get(details, "thinking_tokens"), "thinking_tokens") or 0
    if reasoning > output:
        if strict:
            raise ValueError("provider usage reasoning tokens exceed total output tokens")
        reasoning = 0
    write_5m, write_1h = cache_writes(
        _get(raw, "cache_creation_input_tokens"), *_split(raw), number
    )
    buckets = {
        "input": number(_get(raw, "input_tokens"), "input_tokens"),
        "output": output - reasoning,
        "cache_read": number(_get(raw, "cache_read_input_tokens"), "cache_read_input_tokens"),
        "cache_write_5m": write_5m,
        "cache_write_1h": write_1h,
        "reasoning": reasoning,
        **_tools(raw, number),
    }
    return {name: value for name, value in buckets.items() if value}


def token_counts(raw: Any) -> dict[str, int]:
    """:func:`read_usage` for an imported block: a count it cannot read is skipped."""
    return read_usage(raw if isinstance(raw, dict) else None, count)


def side_calls(raw: Any, number: Number) -> list[SideCall]:
    """The passes billed on top of *raw*'s own counts, in the order they ran."""
    if raw is None or _copied(raw, number):
        return []
    found = []
    for item in _passes(raw):
        kind = _get(item, "type")
        side = _SIDE_KINDS.get(kind) if isinstance(kind, str) else None
        tokens = read_usage(item, number) if side else {}
        if side is None or not tokens:
            continue
        named = _get(item, "model")
        model = str(named)[:256] if isinstance(named, str) else ""
        # An advisor that names no model is unknown, never the caller's model.
        found.append(SideCall(side, None if side == "compaction" else model, tokens))
    return found


def side_tier(kind: str, tier: str | None) -> str | None:
    """The tier a side call bills at when its response billed at *tier*.

    A compaction runs the response's own model at its own settings. An advisor is
    a separate call to another model: the region and a batch hold for both, fast
    mode and Priority do not.
    """
    if kind == "compaction" or tier is None or tier.startswith("batch"):
        return tier
    return "us" if tier == "us" or tier.endswith("_us") else None


__all__ = [
    "SideCall",
    "cache_writes",
    "count",
    "read_usage",
    "side_calls",
    "side_tier",
    "token_counts",
]
