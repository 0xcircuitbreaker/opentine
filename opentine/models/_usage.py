"""Provider wire-usage normalization and billing response helpers."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from opentine._usage_anthropic import SideCall, read_usage, side_calls
from opentine.billing import Usage

_MISSING = object()
_MAX_SAFE_INTEGER = (1 << 53) - 1


def _safe_total(*counts: int) -> int | None:
    total = sum(counts)
    return total if total <= _MAX_SAFE_INTEGER else None


def value(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def missing_usage_dimensions(raw: Any, fields: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    def present(name: str) -> bool:
        if isinstance(raw, Mapping):
            return name in raw and raw[name] is not None
        return raw is not None and hasattr(raw, name) and getattr(raw, name) is not None

    return tuple(dimension for dimension, names in fields.items() if not any(map(present, names)))


def integer(obj: Any, name: str, default: int = 0) -> int:
    raw = value(obj, name, default)
    if raw is None:
        return 0
    if type(raw) is int and 0 <= raw <= _MAX_SAFE_INTEGER:
        return raw
    if (
        type(raw) is float
        and math.isfinite(raw)
        and raw.is_integer()
        and 0 <= raw <= _MAX_SAFE_INTEGER
    ):
        return int(raw)
    raise ValueError(f"provider usage.{name} must be a non-negative safe integer")


def _first_value(*candidates: tuple[Any, str], default: Any = 0) -> Any:
    for source, name in candidates:
        raw = value(source, name, _MISSING)
        if raw is not _MISSING and raw is not None:
            return raw
    return default


def alias_integer(obj: Any, *names: str) -> int:
    """Read the first present-and-non-null spelling of an aliased integer field.

    Shares missing_usage_dimensions' notion of presence: a spelling that is
    present but null never masks a populated alias behind it.
    """
    for name in names:
        raw = value(obj, name, _MISSING)
        if raw is not _MISSING and raw is not None:
            return integer({name: raw}, name)
    return 0


def usage_field_present(raw: Any, *paths: tuple[str, ...]) -> bool:
    """Return whether any nested provider field is present and non-null."""
    for path in paths:
        current = raw
        for name in path:
            current = value(current, name, _MISSING)
            if current is _MISSING or current is None:
                break
        else:
            return True
    return False


def _wire_count(raw: Any, name: str) -> int:
    return integer({name: raw}, name)


def anthropic_usage(raw: Any, *, cache_inclusive: bool = False) -> Usage:
    counts = read_usage(raw, _wire_count, strict=True)
    if cache_inclusive:  # a compatible server that counts cache inside input_tokens
        cached = sum(value for name, value in counts.items() if name.startswith("cache_"))
        counts["input"] = max(0, counts.get("input", 0) - cached)
    return _anthropic_buckets(counts)


def _anthropic_buckets(counts: dict[str, int]) -> Usage:
    # A tool call is billed per request: it is a dimension, never a token.
    tokens = [count for name, count in counts.items() if not name.startswith("requests:")]
    return Usage.from_dict({**counts, "total": _safe_total(*tokens)})


def anthropic_side_calls(raw: Any) -> list[tuple[SideCall, Usage]]:
    """The compaction and advisor passes billed beside a response's own usage."""
    return [(call, _anthropic_buckets(call.tokens)) for call in side_calls(raw, _wire_count)]


def ollama_usage(raw: Mapping[str, Any]) -> Usage:
    extra = {
        key: raw[key]
        for key in (
            "total_seconds",
            "load_seconds",
            "prompt_eval_seconds",
            "eval_seconds",
        )
        if raw.get(key) is not None
    }
    input_count = integer(raw, "prompt_eval_count")
    output_count = integer(raw, "eval_count")
    cached = min(integer(raw, "prompt_eval_cached_count"), input_count)  # a subset of input
    return Usage(
        input=input_count - cached,
        cache_read=cached,
        output=output_count,
        total=_safe_total(input_count, output_count),
        extra=extra,
    )


from opentine.models._usage_google import google_usage as google_usage  # noqa: E402
from opentine.models._usage_openai import openai_missing_usage as openai_missing_usage  # noqa: E402
from opentine.models._usage_openai import openai_usage as openai_usage  # noqa: E402
