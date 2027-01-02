"""Token counts from one Anthropic ``usage`` block, as exclusive buckets.

``input_tokens`` excludes cache reads and writes, which arrive beside it;
``output_tokens`` includes thinking. Cache writes come as a total and, in newer
replies, split by lifetime under ``cache_creation``. The part of the total the
split does not explain is a five-minute write (the default lifetime). A block
whose own total says nothing was written has no writes, whatever its split says:
a copied block keeps an old split under zeroed counters.
"""

from __future__ import annotations

from typing import Any

_MAX_SAFE_INTEGER = (1 << 53) - 1


def count(value: Any) -> int | None:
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


def cache_writes(total: Any, five_minutes: Any, one_hour: Any) -> tuple[int, int]:
    """``(5-minute, 1-hour)`` write counts from a total and its split, either absent."""
    written, short, long = count(total), count(five_minutes) or 0, count(one_hour) or 0
    if written == 0:
        return 0, 0
    return short + max(0, (written or 0) - short - long), long


def token_counts(raw: Any) -> dict[str, int]:
    """The non-zero OpenTine buckets of an Anthropic ``usage`` dict."""
    raw = raw if isinstance(raw, dict) else {}
    creation = raw.get("cache_creation")
    creation = creation if isinstance(creation, dict) else {}
    short, long = cache_writes(
        raw.get("cache_creation_input_tokens"),
        creation.get("ephemeral_5m_input_tokens"),
        creation.get("ephemeral_1h_input_tokens"),
    )
    output = count(raw.get("output_tokens")) or 0
    details = raw.get("output_tokens_details")
    reasoning = count(details.get("thinking_tokens")) if isinstance(details, dict) else None
    reasoning = reasoning if reasoning is not None and reasoning <= output else 0
    found = {
        "input": count(raw.get("input_tokens")),
        "output": output - reasoning,
        "cache_read": count(raw.get("cache_read_input_tokens")),
        "cache_write_5m": short,
        "cache_write_1h": long,
        "reasoning": reasoning,
    }
    return {name: value for name, value in found.items() if value}


__all__ = ["cache_writes", "count", "token_counts"]
