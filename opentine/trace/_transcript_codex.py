"""Import a Codex CLI session rollout (``~/.codex/sessions/**/rollout-*.jsonl``).

Each line is ``{"timestamp", "type", "payload"}``. ``session_meta`` names the
session and its ``model_provider``; ``turn_context`` names the model for the
turn that follows; ``response_item`` carries messages, tool calls
(``function_call``/``custom_tool_call``/``local_shell_call``) and their outputs;
``event_msg`` carries the user's prompt and, after each model call, a
``token_count``; :mod:`opentine.trace._codex_meter` reads the calls from it and from
the newer ``token_usage_record``. ``thread_settings_applied`` names the service
tier; calls made where none is named are priced as standard, with a warning.

Codex re-emits ``token_count`` when nothing was spent (rate-limit refreshes, a
resumed session), so a call is counted only when the running
``total_token_usage`` moved. Usage follows the OpenAI convention: input includes
cached and cache-writing tokens, output includes ``reasoning_output_tokens``.

A copied fork opens with its parent's history. Codex stamps its own thread id on
the first settings or usage record it writes for the fork: every call before that
is the parent's and is kept as context without usage. When no such record
follows, the calls stay billed and a warning says some may be the parent's.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from opentine.trace._codex_meter import Counts, Meter, buckets
from opentine.trace._import_notes import as_context, untiered, with_warnings
from opentine.trace._provider_alias import canonical_provider
from opentine.trace._transcript_common import (
    SHAPE_ERRORS,
    Chain,
    label,
    note_skipped,
    records,
    text_of,
)
from opentine.trace.schema import TraceEvent

FORMAT = "codex-session"
_TOOL_CALLS = ("function_call", "custom_tool_call", "local_shell_call", "web_search_call")
_TOOL_OUTPUTS = ("function_call_output", "custom_tool_call_output")


class _Builder:
    def __init__(self) -> None:
        self.chain = Chain("codex")
        self.thread = ""  # this file's own thread, from its first session_meta
        self.fork = False  # inside history copied from a parent thread
        self.model = ""
        self.provider = "openai"
        self.tier: str | None = None
        self.untiered = 0  # calls whose service tier nothing stated
        self.meter = Meter()
        self.call = -1  # index of the newest model event
        self.calls: dict[str, dict[str, Any]] = {}
        self.said: list[str] = []
        self.pending_calls: list[dict[str, Any]] = []

    def feed(self, record: dict[str, Any]) -> None:
        payload = record.get("payload")
        payload = payload if isinstance(payload, dict) else {}
        when = record.get("timestamp")
        kind = record.get("type")
        if kind == "session_meta":
            if self.thread:
                return  # a fork also carries its parent's
            self.thread = str(payload.get("id") or payload.get("session_id") or "codex")
            self.chain.trace_id = self.thread
            self.fork = bool(payload.get("forked_from_id")) and not payload.get("history_base")
            self._serves(payload.get("model_provider"))
        elif kind == "turn_context":
            self.model = str(payload.get("model") or self.model)
        elif kind == "event_msg":
            self._event(payload, when)
        elif kind == "token_usage_record":
            self._record(payload, when)
        elif kind == "response_item":
            self._item(payload, when)

    def _event(self, payload: dict[str, Any], when: Any) -> None:
        kind = payload.get("type")
        if kind == "user_message" and payload.get("message"):
            self.chain.add("human", when, "", actor="user", inputs={"text": payload["message"]})
        elif kind == "agent_message" and isinstance(payload.get("message"), str):
            self.said.append(payload["message"])
        elif kind == "thread_settings_applied":
            settings = payload.get("thread_settings")
            settings = settings if isinstance(settings, dict) else {}
            if payload.get("thread_id") == self.thread:
                self._own()
            self.model = str(settings.get("model") or self.model)
            self._serves(settings.get("model_provider_id"))
            tier = settings.get("service_tier")
            self.tier = label(tier)[:64] if isinstance(tier, str) and tier else None
        elif kind == "token_count":
            info = payload.get("info")
            info = info if isinstance(info, dict) else {}
            last, total = info.get("last_token_usage"), info.get("total_token_usage")
            if not isinstance(last, dict) or not isinstance(total, dict):
                return
            calls, moved = self.meter.totals(last, total)
            for used in calls[:-1]:  # a response Codex did not report: nothing was said
                self._call(used, self.model, when, {"text": ""})
            for used in calls[-1:]:
                self._call(used, self.model, when, self._said())
            if moved and not calls:
                self._complete()

    def _serves(self, provider: Any) -> None:
        if isinstance(provider, str) and provider:
            self.provider = canonical_provider(provider) or "openai"

    def _record(self, payload: dict[str, Any], when: Any) -> None:
        owner = payload.get("thread_id")
        if self.thread and isinstance(owner, str) and owner not in ("", self.thread):
            return  # copied with a fork's history; its token_count follows
        self._own()
        used = self.meter.record(str(payload.get("response_id") or ""), payload.get("usage"))
        if used is not None:
            self._call(used, str(payload.get("model") or self.model), when, self._said())

    def _said(self) -> dict[str, Any]:
        outputs: dict[str, Any] = {"text": "\n".join(self.said)}
        if self.pending_calls:
            outputs["tool_calls"] = self.pending_calls
        self.said, self.pending_calls = [], []
        return outputs

    def _complete(self) -> None:
        """Give the recorded call the text and tool calls that came after its record."""
        if not (self.said or self.pending_calls) or self.call < 0:
            return
        event, more = self.chain.events[self.call], self._said()
        outputs = dict(event.outputs)
        outputs["text"] = "\n".join(part for part in (outputs["text"], more["text"]) if part)
        if more.get("tool_calls"):
            outputs["tool_calls"] = [*outputs.get("tool_calls", []), *more["tool_calls"]]
        self.chain.events[self.call] = replace(event, outputs=outputs)

    def _call(self, used: Counts, model: str, when: Any, outputs: dict[str, Any]) -> None:
        self.untiered += self.tier is None and self.provider == "openai"
        self.chain.add(
            "model",
            when,
            "",
            actor="assistant",
            model=model,
            provider=self.provider,
            inputs={"service_tier": self.tier} if self.tier else {},
            outputs=outputs,
            usage=buckets(used),
            attributes={"source": FORMAT},
        )
        self.call = len(self.chain.events) - 1

    def _item(self, payload: dict[str, Any], when: Any) -> None:
        kind = payload.get("type")
        if kind in _TOOL_CALLS:
            call_id = str(payload.get("call_id") or payload.get("id") or "")
            call = {
                "id": call_id,
                "name": label(payload.get("name") or kind),
                "arguments": payload.get("arguments", payload.get("input", payload.get("action"))),
            }
            self.calls[call_id] = call
            self.pending_calls.append(call)
            if kind == "web_search_call":
                self._tool(call, payload.get("status"), when)
        elif kind in _TOOL_OUTPUTS:
            # A call's arguments are recorded with its first output only: a
            # second output naming the same call must not copy them again.
            call = self.calls.pop(str(payload.get("call_id") or ""), {})
            self._tool(
                call or {"id": payload.get("call_id"), "name": "tool"}, payload.get("output"), when
            )

    def _tool(self, call: dict[str, Any], output: Any, when: Any) -> None:
        self.chain.add(
            "tool",
            when,
            f"tool:{call.get('id') or ''}",
            actor=str(call.get("name") or "tool"),
            inputs={"name": call.get("name"), "arguments": call.get("arguments")},
            outputs={"result": text_of(output)},
            attributes={"source": FORMAT},
        )

    def _own(self) -> None:
        """The thread's own records begin: the calls so far were its parent's."""
        if not self.fork:
            return
        self.fork, self.untiered, self.call = False, 0, -1
        self.meter.unseen = False
        self.said, self.pending_calls = [], []
        self.chain.events = [
            as_context(event, "codex.copied_context") if event.kind == "model" else event
            for event in self.chain.events
        ]

    def finish(self) -> list[TraceEvent]:
        warnings = untiered(self.untiered)
        if self.fork and self.call >= 0:
            warnings.append("forked session: some calls may be copied from its parent")
        elif self.meter.unseen:
            warnings.append("the session's earlier usage is not in this file")
        return with_warnings(self.chain.events, warnings)


def codex_session_events(source: str | Path | list[Any]) -> list[TraceEvent]:
    builder = _Builder()
    skipped = 0
    for record in records(source):
        try:
            builder.feed(record)
        except SHAPE_ERRORS:
            skipped += 1
    return note_skipped(builder.finish(), skipped)


def looks_like_codex(record: dict[str, Any]) -> bool:
    return isinstance(record.get("payload"), dict) and record.get("type") in (
        "session_meta",
        "turn_context",
        "response_item",
        "event_msg",
        "token_usage_record",
    )


__all__ = ["FORMAT", "codex_session_events", "looks_like_codex"]
