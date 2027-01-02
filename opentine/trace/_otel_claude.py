"""Claude Code's OpenTelemetry spans and log events as event fields.

See :mod:`opentine.trace._otel_dialects` for the event names. Claude Code 2.1.300
and later split ``cache_creation_tokens`` by lifetime
(``cache_creation_5m_tokens``, ``cache_creation_1h_tokens``; both 0 when the API
did not say). A one-hour write costs more than a five-minute one, so a total
without its split is priced as five-minute writes, with a warning.
"""

from __future__ import annotations

from typing import Any

from opentine._usage_anthropic import cache_writes, count
from opentine.trace._import_helpers import IMPORT_WARNINGS, note_import_warning
from opentine.trace._transcript_usage import claude_tier

Fields = dict[str, Any]

_WRITES = ("cache_creation_tokens", "cache_creation_5m_tokens", "cache_creation_1h_tokens")


def _present(**dimensions: int | None) -> dict[str, int]:
    return {name: value for name, value in dimensions.items() if value}


def claude_usage(attributes: dict[str, Any]) -> dict[str, int]:
    """Claude Code's bare counters: input excludes cache reads and writes."""
    total, five_minutes, one_hour = (attributes.get(key) for key in _WRITES)
    short, long = cache_writes(total, five_minutes, one_hour)
    return _present(
        input=count(attributes.get("input_tokens")),
        output=count(attributes.get("output_tokens")),
        cache_read=count(attributes.get("cache_read_tokens")),
        cache_write_5m=short,
        cache_write_1h=long,
    )


def claude_warnings(attributes: dict[str, Any]) -> None:
    """Note on *attributes* a cache write whose lifetime the emitter did not say."""
    total, *split = (count(attributes.get(key)) or 0 for key in _WRITES)
    if total > sum(split):
        note_import_warning(
            attributes, "cache write lifetime not reported; priced as 5-minute writes"
        )


def ms(value: Any) -> float:
    milliseconds = count(value)
    return milliseconds / 1000 if milliseconds else 0.0


def _speed(attributes: dict[str, Any]) -> dict[str, Any]:
    speed = attributes.get("speed")
    return {"speed": speed} if speed not in (None, "", "normal", "standard") else {}


def _tier(attributes: dict[str, Any]) -> dict[str, Any]:
    tier = claude_tier(attributes.get("speed"), attributes.get("inference_geo"))
    return {"inputs": {"service_tier": tier}} if tier else {}


def claude_span(name: str, attributes: dict[str, Any]) -> Fields | None:
    """Fields for a Claude Code span, ``{"skip": True}`` for one that is not a step."""
    if name == "claude_code.llm_request":
        model = str(attributes.get("model") or attributes.get("gen_ai.request.model") or "")
        claude_warnings(attributes)
        success = str(attributes.get("success", "true")).lower() != "false"
        return {
            "kind": "model" if success else "error",
            "model": model,
            "provider": "anthropic",
            "usage": claude_usage(attributes),
            **_tier(attributes),
            "outputs": {"text": attributes["response.model_output"]}
            if isinstance(attributes.get("response.model_output"), str)
            else {},
        }
    if name == "claude_code.tool":
        tool = str(attributes.get("tool_name") or "tool")
        return {"kind": "tool", "actor": tool, "inputs": {"name": tool}}
    if name == "claude_code.tool.blocked_on_user":
        return {"kind": "approval", "outputs": {"decision": attributes.get("decision")}}
    if name == "claude_code.interaction":
        prompt = attributes.get("user_prompt")
        text = prompt if isinstance(prompt, str) and prompt != "<REDACTED>" else ""
        return {"kind": "human", "inputs": {"text": text} if text else {}}
    if name == "claude_code.hook":
        return {"kind": "policy", "inputs": {"hook": attributes.get("hook_name")}}
    if name == "claude_code.tool.execution":
        return {"skip": True}  # its claude_code.tool parent is the tool step
    return None


def claude_log(name: str, a: dict[str, Any]) -> Fields | None:
    if name == "api_request":
        extra = {"claude_code.cost_usd": a["cost_usd"]} if a.get("cost_usd") is not None else {}
        claude_warnings(a)
        if IMPORT_WARNINGS in a:
            extra[IMPORT_WARNINGS] = a[IMPORT_WARNINGS]
        return {
            "kind": "model",
            "model": str(a.get("model") or ""),
            "provider": "anthropic",
            "usage": claude_usage(a),
            "duration": ms(a.get("duration_ms")),
            "attributes": {**_speed(a), **extra},
            **_tier(a),
        }
    if name == "user_prompt":
        prompt = a.get("prompt")
        return {"kind": "human", "inputs": {"text": prompt} if isinstance(prompt, str) else {}}
    if name == "tool_result":
        tool = str(a.get("tool_name") or "tool")
        return {
            "kind": "tool",
            "actor": tool,
            "inputs": {"name": tool, "arguments": a.get("tool_input") or a.get("tool_parameters")},
            "outputs": {"success": a.get("success"), "error": a.get("error_type")},
            "duration": ms(a.get("duration_ms")),
        }
    if name == "tool_decision":
        return {
            "kind": "approval",
            "inputs": {"name": a.get("tool_name")},
            "outputs": {"decision": a.get("decision")},
        }
    if name in ("api_error", "api_refusal"):
        return {
            "kind": "error",
            "model": str(a.get("model") or ""),
            "outputs": {"error": a.get("error")},
        }
    return None


__all__ = ["claude_log", "claude_span", "claude_usage", "ms"]
