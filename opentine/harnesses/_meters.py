"""Bounded numbers a harness reports: cost, duration and counts."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

#: The largest meter (USD, seconds) or count a CLI event may report. A JSON
#: integer has no bound, and ``float`` of one past ~1e308 raised OverflowError,
#: which escaped the reader and killed the run (final pass 5, #10).
MAX_METER = 1e15
MAX_COUNT = 2**53 - 1


def bounded_number(value: Any) -> float | None:
    """*value* as a finite number in ``[0, MAX_METER]``, else ``None``."""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and 0 <= number <= MAX_METER else None


def _meter(value: Any, name: str) -> float:
    number = bounded_number(value)
    if number is None:
        raise ValueError(f"harness {name} must be finite and non-negative, at most {MAX_METER:g}")
    return number


def meter_value(data: Mapping[str, Any], *names: str) -> Any:
    """Return the first present, non-null external metric, or zero."""
    for name in names:
        value = data.get(name)
        if value is not None:
            return value
    return 0.0


def reported_meter(data: Mapping[str, Any], *names: str) -> tuple[float, dict[str, str]]:
    """A CLI event's figure and, when it is malformed, a warning field for the step.

    The generic JSON parsers passed the raw ``cost``/``price`` to ``HarnessStep``,
    whose check raises: one malformed figure ended the run it described and every
    later event, the CLI's closing cost included, was lost (final pass 2, #9).
    """
    value = meter_value(data, *names)
    try:
        return _meter(value, names[0]), {}
    except ValueError:
        return 0.0, {"meter_warning": f"malformed {names[0]} ignored"}


def _numeric(value: Any) -> float:
    """Coerce a harness-reported metric to a number, or 0.0 if it is not one."""
    number = bounded_number(value)
    return 0.0 if number is None else number


def duration_seconds(data: Mapping[str, Any]) -> Any:
    """Read a harness-reported duration as seconds, converting ``*_ms`` fields.

    ``Step.duration`` is seconds — it is rendered as ``…s`` and compared against
    ``Budget.max_duration``. Storing a millisecond field verbatim inflates every
    reported duration 1000x and can abort a run on a duration budget it never
    actually exceeded.
    """
    seconds = _numeric(meter_value(data, "duration", "duration_s", "duration_seconds"))
    if seconds:
        return seconds
    millis = _numeric(meter_value(data, "duration_ms", "duration_millis", "latency_ms"))
    # Coerce before deciding, not after. Harnesses emit JSON numbers as strings
    # ({"duration_ms": "1500"}), and a type check that ran first passed those
    # through unconverted — keeping the whole 1000x inflation the conversion
    # exists to remove, which can abort a run on a duration budget it never hit.
    return millis / 1000.0 if millis else 0.0
