"""OpenAI Responses and Chat Completions usage as exclusive buckets."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

from opentine.billing import Usage
from opentine.models._usage import (
    _first_value,
    _safe_total,
    alias_integer,
    integer,
    missing_usage_dimensions,
    usage_field_present,
    value,
)


def openai_missing_usage(raw: Any, *, require_cache_write: bool = False) -> tuple[str, ...]:
    missing = list(
        missing_usage_dimensions(
            raw,
            {
                "input": ("input_tokens", "prompt_tokens"),
                "output": ("output_tokens", "completion_tokens"),
            },
        )
    )
    cache_write_paths = (
        ("input_tokens_details", "cache_write_tokens"),
        ("prompt_tokens_details", "cache_write_tokens"),
        ("input_tokens_details", "cache_creation_input_tokens"),
        ("prompt_tokens_details", "cache_creation_input_tokens"),
        ("input_tokens_details", "cache_write_tokens_details"),
        ("prompt_tokens_details", "cache_write_tokens_details"),
        ("cache_write_tokens",),
    )
    if require_cache_write and not usage_field_present(raw, *cache_write_paths):
        missing.append("cache_write_5m")
    return tuple(missing)


#: Top-level cached-read spellings (DeepSeek, Inception, ...).
_CACHED = "cached_tokens prompt_cache_hit_tokens num_cached_tokens cached_input_tokens".split()


def _cache_writes(
    raw: Any, details: tuple[Any, Any], detail: Callable[..., int]
) -> tuple[int, int]:
    """``(default-lifetime, long-lifetime)`` cache writes.

    OpenAI splits ``cache_write_tokens`` into 30-minute and 12-hour writes, which
    have their own prices. Cards name the two lifetimes ``cache_write_5m`` and
    ``cache_write_1h``: the vendor's default one and its longer one.
    """
    written = detail(
        details,
        "cache_write_tokens",
        "cache_creation_input_tokens",
        fallbacks=("cache_write_tokens",),
    )
    split = (
        value(details[0], "cache_write_tokens_details"),
        value(details[1], "cache_write_tokens_details"),
    )
    short, long = detail(split, "ttl_30m_tokens"), detail(split, "ttl_12h_tokens")
    if short or long:  # a total above its split keeps the remainder at the default
        return max(written, short + long) - long, long
    return written, detail(details, "cache_write_1h_tokens")


#: Hosted tools OpenAI bills per call, beside the tokens, by their output item.
_TOOL_CALLS = {
    "web_search_call": "web_search",
    "file_search_call": "file_search",
    "code_interpreter_call": "code_interpreter",
    "image_generation_call": "image_generation",  # the image model's own tokens
    "shell_call": "shell",  # its container
}


def openai_tool_calls(response: Any, request: Any = None) -> dict[str, int]:
    """``requests:<tool>`` counts of the hosted tools a reply ran.

    A card without a rate for one gives ``partial``. Opening or searching a page a web
    search found is not a search. Chat Completions lists no calls: a request with
    ``web_search_options`` searches once.
    """
    counts: dict[str, int] = {}
    output = value(response, "output")
    for item in output if isinstance(output, (list, tuple)) else ():
        kind = value(item, "type")
        tool = _TOOL_CALLS.get(kind) if isinstance(kind, str) else None
        if tool is None or value(item, "status") not in (None, "completed"):
            continue
        if tool == "shell" and value(value(item, "environment"), "type") == "local":
            continue  # ran on the caller's machine
        if tool == "web_search" and value(value(item, "action"), "type") not in (None, "search"):
            continue
        counts[f"requests:{tool}"] = counts.get(f"requests:{tool}", 0) + 1
    if not counts and output is None and value(request, "web_search_options") is not None:
        counts["requests:web_search"] = 1
    return counts


def with_tool_calls(usage: Usage, calls: dict[str, int]) -> Usage:
    return replace(usage, extra={**usage.extra, **calls}) if calls else usage


def openai_usage(
    raw: Any, *, additive_reasoning: bool = False, additive_audio: bool = False
) -> Usage:
    """Normalize Responses or Chat Completions usage into exclusive buckets.

    *additive_audio*: the vendor (Mistral) counts audio input beside
    ``prompt_tokens`` instead of inside it. Its own total says which was done.
    """
    input_total = alias_integer(raw, "input_tokens", "prompt_tokens")
    output_total = alias_integer(raw, "output_tokens", "completion_tokens")
    input_details = (value(raw, "input_tokens_details"), value(raw, "prompt_tokens_details"))
    output_details = (value(raw, "output_tokens_details"), value(raw, "completion_tokens_details"))

    # Each field is read from whichever details spelling carries it — the same
    # either-object presence rule openai_missing_usage applies — then falls back
    # to top-level fields used by OpenAI-compatible providers (e.g. DeepSeek's
    # prompt_cache_hit_tokens) so cache reads bill at the cache rate, not as input.
    def detail(details: tuple[Any, Any], *names: str, fallbacks: tuple[str, ...] = ()) -> int:
        candidates = [(source, name) for name in names for source in details]
        raw_value = _first_value(*candidates, *((raw, name) for name in fallbacks))
        return integer({"value": raw_value}, "value")

    cached = detail(input_details, "cached_tokens", fallbacks=tuple(_CACHED))
    write_5m, write_1h = _cache_writes(raw, input_details, detail)
    reasoning = detail(output_details, "reasoning_tokens", fallbacks=("reasoning_tokens",))
    audio = detail(input_details, "audio_tokens") if additive_audio else 0
    reported_total = integer(raw, "total_tokens")
    if audio and not 0 < reported_total < input_total + output_total + audio:
        input_total += audio
    if cached + write_5m + write_1h > input_total:
        raise ValueError("provider usage input sub-buckets exceed total input tokens")
    if not additive_reasoning and reasoning > output_total:
        raise ValueError("provider usage reasoning tokens exceed total output tokens")
    normalized_output = output_total if additive_reasoning else output_total - reasoning
    computed_total = _safe_total(input_total, output_total, reasoning if additive_reasoning else 0)
    # Audio and image tokens (gpt-audio, gpt-realtime, image generation) are
    # priced apart from text; split them out of the text buckets, bounded by
    # what those buckets hold so a provider's overlap never goes negative.
    fresh = input_total - cached - write_5m - write_1h
    extra: dict[str, int] = {}
    # Input audio_tokens/image_tokens count cached media too: cached_tokens_details
    # breaks the cache out. The cached share has its own rate and leaves the cached
    # text; only the uncached share leaves the fresh bucket.
    cached_details = tuple(value(source, "cached_tokens_details") for source in input_details)
    for side, details, room in (("input", input_details, fresh), ("output", output_details, None)):
        for modality in ("audio", "image"):
            reported = detail(details, f"{modality}_tokens")
            if room is not None:
                hit = min(detail(cached_details, f"{modality}_tokens"), cached)
                if hit:
                    extra[f"cache_read_{modality}"] = hit
                    cached -= hit
                reported = max(0, reported - hit)
            count = min(reported, normalized_output if room is None else room)
            if count:
                extra[f"{side}_{modality}"] = count
                if room is None:
                    normalized_output -= count
                else:
                    room -= count
        if room is not None:
            fresh = room
    return Usage(
        input=fresh,
        output=normalized_output,
        cache_read=cached,
        cache_write_5m=write_5m,
        cache_write_1h=write_1h,
        reasoning=reasoning,
        total=reported_total or computed_total,
        extra=extra,
    )
