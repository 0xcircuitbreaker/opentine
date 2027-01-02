"""Keeping the usage a stream reported before it broke off.

The provider bills what it generated. When a stream fails part way, the counts
seen so far are emitted as its one ``usage`` event, and travel on the exception
(``opentine_response``) for a caller that records the failed call. They are a
lower bound, so the billing is ``partial``; with no counts it is ``unknown``.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from typing import Any

from opentine.models._streaming import TextBuffer
from opentine.models._usage import value

_WARNING = "the stream broke off; tokens generated after the last usage report are not counted"


def broken_stream(
    exc: Exception, meter: Callable[..., dict[str, Any]], *seen: Any, text: str = ""
) -> dict[str, Any]:
    """The ``usage`` event of a stream that raised *exc* after reporting *seen*."""
    try:
        metered = meter(*seen)
    except (TypeError, ValueError):  # the counts themselves are what broke
        metered = meter(None)
    billing = dict(metered["billing"])
    billing["calculation"] = {**billing["calculation"], "stream_interrupted": True}
    if billing["status"] != "unmetered":
        counted = billing["status"] in ("complete", "partial") and any(metered["usage"].values())
        billing["status"] = "partial" if counted else "unknown"
        billing["amount_usd"] = None
        billing["warnings"] = [*billing["warnings"], _WARNING]
    metered = {**metered, "billing": billing}
    with suppress(AttributeError, TypeError):  # an exception type that takes no attributes
        exc.opentine_response = {"text": text, **metered}  # type: ignore[attr-defined]
    return {"type": "usage", **metered}


class AnthropicSeen:
    """The reply as far as a Messages stream has told it: model, usage and text."""

    def __init__(self) -> None:
        self.model: Any = None
        self.usage: dict[str, Any] | None = None
        self.text = TextBuffer("Anthropic aggregate text")

    def add(self, event: Any) -> None:
        kind = value(event, "type")
        if kind == "message_start":
            message = value(event, "message")
            self.model = value(message, "model")
            self._merge(value(message, "usage"))
        elif kind == "message_delta":  # cumulative: the later count replaces the earlier
            self._merge(value(event, "usage"))
        elif kind == "content_block_delta":
            self.text.add(value(value(event, "delta"), "text"))

    def _merge(self, usage: Any) -> None:
        if usage is None:
            return
        dump = getattr(usage, "model_dump", None)
        found = dump() if callable(dump) else usage if isinstance(usage, dict) else vars(usage)
        known = {name: count for name, count in found.items() if count is not None}
        self.usage = {**(self.usage or {}), **known}

    def reply(self) -> dict[str, Any] | None:
        if self.usage is None:
            return None
        return {"model": self.model, "usage": self.usage}


__all__ = ["AnthropicSeen", "broken_stream"]
