"""Turn one proxied exchange into ``Run.add_step`` arguments for ``tine record``.

Usage normalisation is the adapters' own (:func:`openai_usage`,
:func:`anthropic_usage`); this module only finds the usage object, the model and
the reply text in a JSON body or an SSE stream. The recorded ``service_tier`` is
the one the reply says it ran at; what the request asked for, when it differs, is
kept beside it as ``requested_service_tier``.
"""

from __future__ import annotations

import json
from typing import Any, NamedTuple

from opentine._record_proxy import UPSTREAMS
from opentine._usage_anthropic import side_tier
from opentine.models._anthropic_rules import pricing_tier
from opentine.models._google_billing import google_service_tier
from opentine.models._usage import (
    anthropic_side_calls,
    anthropic_usage,
    google_usage,
    openai_usage,
)


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _sse_events(raw: bytes) -> list[dict[str, Any]]:
    events = []
    for line in raw.split(b"\n"):  # not splitlines(): a reply may hold U+2028 as it is
        if line.startswith(b"data:"):
            item = _json(line[5:].strip())
            if isinstance(item, dict):
                events.append(item)
    return events


def _output_text(body: dict[str, Any]) -> str:
    """The text of a Responses API reply."""
    parts = []
    for item in body.get("output") or []:
        content = item.get("content") if isinstance(item, dict) else None
        for part in content if isinstance(content, list) else []:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
    return "".join(parts)


def _openai_reply(body: Any, events: list[dict[str, Any]]) -> tuple[str, str, Any]:
    if isinstance(body, dict):
        choices = body.get("choices") or [{}]
        message = choices[0].get("message") or {} if isinstance(choices[0], dict) else {}
        text = message.get("content") if isinstance(message, dict) else None
        if text is None and isinstance(body.get("output_text"), str):
            text = body["output_text"]
        text = _output_text(body) if text is None else text
        return str(body.get("model") or ""), str(text or ""), body.get("usage")
    model, parts, usage = "", [], None
    for event in events:
        # A Responses API event holds the reply so far; its last one, the usage.
        reply = event["response"] if isinstance(event.get("response"), dict) else event
        model = str(reply.get("model") or model)
        usage = reply.get("usage") or usage
        if event.get("type") == "response.output_text.delta":
            parts.append(str(event.get("delta") or ""))
        for choice in event.get("choices") or []:
            delta = choice.get("delta") if isinstance(choice, dict) else None
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                parts.append(delta["content"])
    return model, "".join(parts), usage


def _anthropic_reply(body: Any, events: list[dict[str, Any]]) -> tuple[str, str, Any]:
    if isinstance(body, dict):
        blocks = body.get("content") or []
        text = "".join(
            b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"
        )
        return str(body.get("model") or ""), text, body.get("usage")
    model, parts, usage = "", [], {}
    for event in events:
        message = event.get("message")
        if isinstance(message, dict):
            model = str(message.get("model") or model)
            usage.update(message.get("usage") or {})
        delta = event.get("delta")
        if isinstance(delta, dict) and isinstance(delta.get("text"), str):
            parts.append(delta["text"])
        if isinstance(event.get("usage"), dict):
            usage.update({k: v for k, v in event["usage"].items() if v is not None})
    return model, "".join(parts), usage or None


def _gemini_reply(body: Any, events: list[dict[str, Any]]) -> tuple[str, str, Any]:
    chunks = [body] if isinstance(body, dict) else events
    model, parts, usage = "", [], None
    for chunk in chunks:
        model = str(chunk.get("modelVersion") or model)
        usage = chunk.get("usageMetadata") or usage
        for candidate in (chunk.get("candidates") or [])[:1]:
            content = candidate.get("content") if isinstance(candidate, dict) else None
            found = content.get("parts") if isinstance(content, dict) else None
            for part in found if isinstance(found, list) else []:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    parts.append(part["text"])
    return model, "".join(parts), usage


def _path_model(path: str) -> str:
    """``gemini-x`` from ``/v1beta/models/gemini-x:generateContent``."""
    _, found, rest = path.partition("/models/")
    return rest.split(":", 1)[0].split("/", 1)[0] if found else ""


_REPLIES = {"anthropic": _anthropic_reply, "gemini": _gemini_reply}
_USAGE = {"anthropic": anthropic_usage, "gemini": google_usage}


class Reply(NamedTuple):
    request: dict[str, Any]
    model: str
    text: str
    usage: Any
    tier: str | None  # the service tier the reply names


def _tier(dialect: str, request: dict[str, Any], usage: Any, found: list[dict[str, Any]]) -> Any:
    usage = usage if isinstance(usage, dict) else {}
    if dialect == "gemini":
        return google_service_tier(usage, None)
    if dialect == "anthropic":
        if not usage:
            return None
        if request.get("speed") == "fast":  # a reply that names no speed ran as asked
            usage = {"speed": "fast", **usage}
        return pricing_tier({"usage": usage}, None, request.get("inference_geo"))
    tier = None
    for item in found:
        reply = item["response"] if isinstance(item.get("response"), dict) else item
        tier = reply.get("service_tier") or tier
    return None if tier == "auto" else tier  # what was asked, not what ran


def read_reply(record: dict[str, Any]) -> Reply:
    """The request and the parts of the reply that matter, from one exchange."""
    dialect = UPSTREAMS[record["upstream"]][3]
    request = _json(record.get("request") or b"")
    request = request if isinstance(request, dict) else {}
    raw = record.get("response") or b""
    sse = "event-stream" in str(record.get("content_type") or "")
    body = None if sse else _json(raw)
    events = _sse_events(raw) if sse else []
    model, text, usage = _REPLIES.get(dialect, _openai_reply)(body, events)
    tier = _tier(dialect, request, usage, [body] if isinstance(body, dict) else events)
    named = isinstance(tier, str) and 0 < len(tier) <= 64
    return Reply(request, model, text, usage, tier if named else None)


def _usage(provider: str, dialect: str, raw: dict[str, Any]) -> dict[str, Any] | None:
    try:
        if provider == "xai":
            # Grok counts reasoning beside the completion; a total that is only
            # input and completion says it was already inside.
            sides = [raw.get(a, raw.get(b)) for a, b in _SIDES]
            known = [n for n in sides if type(n) is int]
            inside = len(known) == 2 and raw.get("total_tokens") == sum(known)
            return openai_usage(raw, additive_reasoning=not inside).to_dict()
        return _USAGE.get(dialect, openai_usage)(raw).to_dict()
    except ValueError:
        return None


_SIDES = (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens"))


def step_args(record: dict[str, Any]) -> dict[str, Any]:
    """Keyword arguments for ``add_step`` describing one model call."""
    return _step(record, read_reply(record))


def call_steps(record: dict[str, Any]) -> list[dict[str, Any]]:
    """:func:`step_args` for every pass the exchange was billed for, its answer last.

    Claude bills a compaction and an advisor beside the answer's own tokens.
    """
    reply = read_reply(record)
    args = _step(record, reply)
    if args["provider"] != "anthropic" or not isinstance(reply.usage, dict):
        return [args]
    try:
        found = anthropic_side_calls(reply.usage)
    except ValueError:
        return [args]
    steps = []
    for call, usage in found:
        billed = side_tier(call.kind, reply.tier)
        steps.append(
            {
                **args,
                "inputs": {"call": call.kind, **({"service_tier": billed} if billed else {})},
                "outputs": {},
                "duration": 0.0,
                "model_info": (args["model_info"] if call.model is None else call.model) or None,
                "usage": usage.to_dict(),
                "error": None,
            }
        )
    return [*steps, args]


def _step(record: dict[str, Any], reply: Reply) -> dict[str, Any]:
    _, _, provider, dialect = UPSTREAMS[record["upstream"]]
    request, model, text, raw_usage, tier = reply
    raw = record.get("response") or b""
    # The query string can carry a key (Gemini's ``?key=``): never record it.
    path = str(record.get("path", "")).split("?", 1)[0]
    model = model or str(request.get("model") or "") or _path_model(path)
    usage = _usage(provider, dialect, raw_usage) if isinstance(raw_usage, dict) else None
    inputs = {"path": path}
    inputs.update(request)
    if tier:
        if request.get("service_tier") not in (None, tier):
            inputs["requested_service_tier"] = request["service_tier"]
        inputs["service_tier"] = tier
    outputs: dict[str, Any] = {"text": text, "status": record.get("status", 0)}
    error = None
    if record.get("error"):
        error = {"type": "UpstreamError", "message": record["error"]}
    elif int(record.get("status") or 0) >= 400:
        error = {"type": "HTTPError", "message": raw[:2000].decode("utf-8", "replace")}
    return {
        "inputs": inputs,
        "outputs": outputs,
        "duration": float(record.get("duration") or 0.0),
        "model_info": model or None,
        "usage": usage,
        "provider": provider,
        "error": error,
    }
