"""Per-record helpers for the Claude Code transcript importer."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from opentine._usage_anthropic import side_tier
from opentine.trace._transcript_common import bounded_id
from opentine.trace._transcript_usage import (
    anthropic_side_calls,
    anthropic_usage,
    claude_tier,
    count,
)
from opentine.trace.schema import TraceEvent

FORMAT = "claude-code-transcript"


@dataclass
class Recorded:
    """One response: the step that holds its usage, and how final that usage is."""

    span_id: str = ""  # "" while no step holds its usage (an error, a fork's copy)
    rank: tuple[int, int] = (0, 0)
    sides: int = 0


class Billed:
    """The API responses already recorded, across a session and its subagents.

    Copies of one response share its request id. A gateway can reuse one message
    id for different requests, so a message id alone marks a copy only when one
    of the two lines names no request. The first copy may hold a placeholder output
    count; the final one, wherever it was written, corrects the recorded step.
    """

    def __init__(self) -> None:
        self._requests: dict[str, Recorded] = {}
        self._messages: dict[str, dict[str, Recorded]] = {}
        self._better: dict[str, tuple[dict[str, int], str | None]] = {}

    def find(self, line: dict[str, Any]) -> tuple[Recorded, bool]:
        """*line*'s response, and whether it was recorded before; records it either way."""
        message, request = (
            bounded_id(key, "response") if isinstance(key, str) and key else ""
            for key in (line["message"].get("id"), line.get("requestId"))
        )
        earlier = self._messages.get(message, {})
        found = self._requests.get(request)
        if found is None and earlier and (not request or "" in earlier):
            found = earlier.get("") or next(iter(earlier.values()))
        copy, entry = found is not None, found or Recorded()
        if request:
            self._requests[request] = entry
        if message:
            self._messages.setdefault(message, {}).setdefault(request, entry)
        return entry, copy

    def improve(self, entry: Recorded, usage: dict[str, Any], tier: str | None) -> int:
        """Keep a later copy's *usage* if it is more final; how many passes were recorded."""
        rank, known = usage_rank(usage), entry.sides
        if not entry.span_id or rank <= entry.rank:
            return -1
        entry.rank, entry.sides = rank, max(known, len(anthropic_side_calls(usage)))
        self._better[entry.span_id] = (anthropic_usage(usage), tier)
        return known

    def corrected(self, events: list[TraceEvent]) -> list[TraceEvent]:
        """*events* with each response's most final usage."""
        for index, item in enumerate(events if self._better else ()):
            if item.span_id in self._better:
                usage, tier = self._better[item.span_id]
                inputs = {**item.inputs, "service_tier": tier} if tier else item.inputs
                events[index] = replace(item, usage=usage, inputs=inputs)
        return events


def same_response(first: dict[str, Any], record: dict[str, Any]) -> bool:
    """Whether two ``assistant`` lines carry blocks of one response."""
    if first["message"].get("id") != record["message"].get("id"):
        return False
    requests = {first.get("requestId") or "", record.get("requestId") or ""} - {""}
    return len(requests) < 2


def copied(record: dict[str, Any]) -> bool:
    """A line a fork copied from the session it was started from."""
    return isinstance(record.get("forkedFrom"), dict)


def provider(model: str) -> str:
    """Claude Code names a Bedrock or Vertex deployment by the model id it sends."""
    lowered = model.lower()
    if lowered.startswith(("anthropic.", "us.anthropic.", "eu.anthropic.", "global.anthropic.")):
        return "bedrock"
    if "@" in lowered:
        return "vertex"
    return "anthropic"


def billed_tier(usage: Any, model: str) -> str | None:
    """The tier one response bills at. A bare Bedrock id runs in one region."""
    usage = usage if isinstance(usage, dict) else {}
    tier = claude_tier(usage.get("speed"), usage.get("inference_geo"), usage.get("service_tier"))
    if not model.lower().startswith("anthropic."):
        return tier
    return f"{tier}_regional" if tier else "regional"


def tool_results_only(record: dict[str, Any], message: Any) -> bool:
    """A ``user`` line that only returns tool results (never a new prompt)."""
    if record.get("type") != "user" or not isinstance(message, dict) or record.get("isMeta"):
        return False
    content = message.get("content")
    return (
        isinstance(content, list)
        and bool(content)
        and all(isinstance(b, dict) and b.get("type") == "tool_result" for b in content)
    )


def flags(record: dict[str, Any]) -> dict[str, Any]:
    flags: dict[str, Any] = {"source": FORMAT}
    if record.get("isSidechain"):
        flags["claude_code.sidechain"] = True
    if copied(record):
        flags["claude_code.forked_from"] = bounded_id(
            record["forkedFrom"].get("sessionId") or "unknown", "session"
        )
    # One user line stamps these on each of its tool results: bound them like
    # the session id, so a huge id is not copied once per result block.
    for key in ("requestId", "promptId", "agentId"):
        if isinstance(record.get(key), str):
            flags[f"claude_code.{key}"] = bounded_id(record[key], key)
    return flags


def usage_rank(usage: dict[str, Any]) -> tuple[int, int]:
    """Which of a response's lines carries its final usage: an early line holds a
    placeholder output count, and may lack the passes a later one lists."""
    passes = usage.get("iterations")
    return count(usage.get("output_tokens")) or 0, len(passes) if isinstance(passes, list) else 0


def side_events(
    message: dict[str, Any], model: str, usage: Any, tier: str | None
) -> Iterator[dict[str, Any]]:
    """Event fields for each compaction or advisor pass the response was billed for."""
    for index, call in enumerate(anthropic_side_calls(usage)):
        ran = model if call.model is None else call.model
        billed = side_tier(call.kind, tier)
        yield {
            "span_id": f"message:{message.get('id') or ''}:{call.kind}:{index}",
            "actor": call.kind,
            "model": ran,
            "provider": provider(ran),
            "inputs": {"call": call.kind, **({"service_tier": billed} if billed else {})},
            "usage": call.tokens,
        }


def listed(content: Any) -> Any:
    # A user line's content may be plain text; any other non-list is no content.
    return content if isinstance(content, (list, str)) else []


def looks_like_claude(record: dict[str, Any]) -> bool:
    return (
        isinstance(record.get("sessionId"), str)
        and record.get("type")
        in (
            "user",
            "assistant",
            "summary",
            "system",
            "attachment",
        )
        and "uuid" in record
        and "provenance" not in record
    )


__all__ = [
    "FORMAT",
    "Billed",
    "Recorded",
    "billed_tier",
    "copied",
    "flags",
    "listed",
    "looks_like_claude",
    "provider",
    "same_response",
    "side_events",
    "tool_results_only",
    "usage_rank",
]
