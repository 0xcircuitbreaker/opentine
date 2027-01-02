"""The events of a Responses stream: text as it comes, then one usage event and the reply."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

from opentine.models._provider_meta import model_name
from opentine.models._stream_break import broken_stream
from opentine.models._streaming import TextBuffer
from opentine.models._terminal import response_terminal
from opentine.models._usage import value

#: The events that end a stream. Anything after one is ignored, so usage is counted once.
_TERMINAL = frozenset(
    {
        "response.completed",
        "response.failed",
        "response.incomplete",
        "response.error",
        "error",
    }
)


async def response_events(
    events: Any, parse: Callable[..., dict[str, Any]], meter: Callable[[Any], dict[str, Any]]
) -> AsyncIterator[dict[str, Any]]:
    seen, text = None, TextBuffer("Responses text")
    try:
        async for event in events:
            event_type = value(event, "type", "")
            seen = value(event, "response") or seen
            if event_type == "response.output_text.delta":
                yield {"type": "text_delta", "text": text.add(value(event, "delta", ""))}
            elif event_type == "response.refusal.delta":
                yield {"type": "refusal_delta", "text": value(event, "delta", "")}
            elif event_type in _TERMINAL:
                break
        else:
            event, event_type = None, ""
    except Exception as exc:
        yield broken_stream(exc, meter, seen, text=text.text)
        raise
    if event is None:
        parsed: dict[str, Any] = {"text": "", "tool_calls": [], "warnings": []}
        response_terminal(
            parsed,
            {"incomplete_details": {"reason": "stream ended before terminal event"}},
            "incomplete",
        )
        metered = meter(None)
    else:
        failed = event_type in {"error", "response.error"}
        response = value(event, "response") or event
        if failed:
            response = {
                "error": value(event, "error") or event,
                "model": value(event, "model"),
                "status": "failed",
                "usage": value(event, "usage"),
            }
        parsed = parse(response, None if failed else event_type.removeprefix("response."))
        metered = meter(response)
        reported_model = model_name(value(response, "model"))
        if reported_model and not failed:
            parsed["model"] = reported_model
    yield {"type": "usage", **metered}
    yield {"type": "response", **parsed, **metered}
