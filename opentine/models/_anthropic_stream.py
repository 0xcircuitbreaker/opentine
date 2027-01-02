"""Streaming for the Anthropic Messages adapter: one usage event, kept if the stream breaks."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

from opentine.models._anthropic_meter import METERED
from opentine.models._client import closing_client
from opentine.models._stream_break import AnthropicSeen, broken_stream
from opentine.models._usage import value


class AnthropicStreamMixin:
    _get_client: Callable[..., Any]
    _kwargs: Callable[..., dict[str, Any]]
    _meter: Callable[..., dict[str, Any]]
    _result: Callable[..., dict[str, Any]]

    async def stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        system: str | None = None,
        temperature: float = 0.0,
    ) -> AsyncIterator[dict[str, Any]]:
        async with closing_client(self._get_client()) as client:
            manager = client.messages.stream(**self._kwargs(messages, tools, system, temperature))
            async with manager as stream:
                seen = AnthropicSeen()
                result = None
                try:
                    async for event in stream:
                        seen.add(event)
                        if value(event, "type") == "content_block_delta":
                            delta = value(event, "delta")
                            text = value(delta, "text")
                            if text:
                                yield {"type": "text_delta", "text": text}
                            thinking = value(delta, "thinking")
                            if thinking:
                                yield {"type": "thinking_delta", "text": thinking}
                    final = getattr(stream, "get_final_message", None)
                    if callable(final):
                        result = self._result(await final())
                except Exception as exc:
                    yield broken_stream(exc, self._meter, seen.reply(), text=seen.text.text)
                    raise
                if result is not None:
                    yield {
                        "type": "usage",
                        **{key: result[key] for key in METERED if key in result},
                    }
                    if (
                        result["tool_calls"]
                        or result.get("refusal")
                        or result.get("reasoning_content")
                        or result.get("anthropic_content")
                    ):
                        yield {"type": "response", **result}
                    return
                metered = self._meter(None)
                yield {"type": "usage", **metered}
                yield {
                    "type": "response",
                    "text": "",
                    "tool_calls": [],
                    "refusal": "incomplete response: stream ended without a final message",
                    "warnings": ["Anthropic stream omitted its final message"],
                    **metered,
                }
