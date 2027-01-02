"""Token-usage conventions of agent-CLI transcripts, as exclusive buckets.

See :mod:`opentine.trace._transcript_common` for which CLI follows which.
"""

from __future__ import annotations

from typing import Any

from opentine._usage_anthropic import SideCall, count, side_calls
from opentine._usage_anthropic import token_counts as anthropic_usage


def _present(**dimensions: int | None) -> dict[str, int]:
    return {name: value for name, value in dimensions.items() if value}


def anthropic_side_calls(raw: Any) -> list[SideCall]:
    """The compaction and advisor passes the block bills beside its own counts."""
    return side_calls(raw if isinstance(raw, dict) else None, count)


def inclusive_usage(
    input_total: Any, cached: Any, output_total: Any, reasoning: Any, cache_write: Any = None
) -> dict[str, int]:
    """Exclusive buckets from OpenAI-style totals that include their sub-counts.

    A total smaller than its own sub-counts cannot include them; it is kept as
    reported rather than turned negative.
    """
    read, write = count(cached) or 0, count(cache_write) or 0
    thought = count(reasoning) or 0
    total_in, total_out = count(input_total), count(output_total)
    if total_in is not None and total_in >= read + write:
        total_in -= read + write
    if total_out is not None and total_out >= thought:
        total_out -= thought
    return _present(
        input=total_in,
        output=total_out,
        cache_read=read,
        cache_write_5m=write,
        reasoning=thought,
    )


def gemini_usage(
    prompt: Any, candidates: Any, cached: Any, thoughts: Any, tool: Any = None
) -> dict[str, int]:
    """Exclusive buckets from Gemini usage metadata (prompt includes the cache)."""
    read, tool_use = count(cached) or 0, count(tool) or 0
    fresh = count(prompt)
    if fresh is not None:
        fresh = (fresh - read if fresh >= read else fresh) + tool_use
    elif tool_use:
        fresh = tool_use
    return _present(
        input=fresh, output=count(candidates), cache_read=read, reasoning=count(thoughts)
    )


def claude_tier(speed: Any, geo: Any) -> str | None:
    """The card modifier a Claude call's ``speed`` / ``inference_geo`` select.

    The same rule as the Claude Code harness capture, so an imported session
    prices fast mode (``fast``/``fast_us``) and US-only inference (``us``) as
    the recorded run would, not at the standard rate.
    """
    fast, us = speed == "fast", geo == "us"
    if fast:
        return "fast_us" if us else "fast"
    return "us" if us else None


__all__ = [
    "anthropic_side_calls",
    "anthropic_usage",
    "claude_tier",
    "count",
    "gemini_usage",
    "inclusive_usage",
]
