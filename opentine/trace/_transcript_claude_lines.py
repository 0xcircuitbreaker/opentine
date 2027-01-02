"""Per-record helpers for the Claude Code transcript importer."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from opentine._usage_anthropic import side_tier
from opentine.trace._transcript_common import bounded_id
from opentine.trace._transcript_usage import anthropic_side_calls, count

FORMAT = "claude-code-transcript"


class Billed:
    """The API responses already recorded, across a session and its subagents.

    Copies of one response share its request id. A gateway can reuse one message
    id for different requests, so a message id alone marks a copy only when one
    of the two lines names no request.
    """

    def __init__(self) -> None:
        self._requests: set[str] = set()
        self._messages: dict[str, set[str]] = {}

    def repeated(self, line: dict[str, Any]) -> bool:
        """Whether *line*'s response was recorded before; records it either way."""
        message, request = (
            bounded_id(key, "response") if isinstance(key, str) and key else ""
            for key in (line["message"].get("id"), line.get("requestId"))
        )
        earlier = self._messages.get(message, set())
        copy = request in self._requests or bool(earlier and (not request or "" in earlier))
        if request:
            self._requests.add(request)
        if message:
            self._messages.setdefault(message, set()).add(request)
        return copy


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


__all__ = [
    "FORMAT",
    "Billed",
    "copied",
    "flags",
    "listed",
    "provider",
    "same_response",
    "side_events",
    "tool_results_only",
    "usage_rank",
]
