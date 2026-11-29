"""Request matching for mixed replay (0.97): which recorded step answers a live request.

A boundary is ``model`` or ``tool:NAME``. A live request matches a recorded step
only when both name the same boundary and their *normalised* requests are
identical. Normalising replaces tool-call ids (the values of the keys in
:data:`ID_KEYS`; ``id`` only on an object shaped like a tool call) with
``#1``, ``#2``, ... in order of first appearance, so a provider minting fresh
ids does not break the match while two requests that differ anywhere else
never match. Nothing is fuzzy: there is no nearest match.

Recorded steps with the same key are served in recorded order, each at most
once (:class:`Pool`). A request with no unserved recorded step left is refused
(:class:`Unmatched`), and the mixed run is not written.
"""

from __future__ import annotations

import hashlib
from collections import deque
from typing import Any

from opentine._canon import _canonical_bytes

ID_KEYS = frozenset({"id", "tool_call_id", "tool_use_id", "call_id"})
# ``id`` is a tool-call id only on an object shaped like a tool call; anywhere else
# (a record id in tool arguments, a message id) it is data and is never renumbered.
_CALL_TYPES = frozenset({"tool_use", "tool_call", "function", "function_call", "server_tool_use"})
_CALL_KEYS = frozenset({"arguments", "input", "function"})


def _is_call(value: dict) -> bool:
    return value.get("type") in _CALL_TYPES or (
        isinstance(value.get("name"), str) and any(k in value for k in _CALL_KEYS)
    )


MAX_DEPTH = 64


class Unmatched(LookupError):
    """A served boundary was asked a request the recording does not hold."""


def _walk(value: Any, ids: dict[str, str], depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError("request nests too deeply to normalise")
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        call = _is_call(value)
        for key in sorted(value, key=str):
            item = value[key]
            if key in ID_KEYS and isinstance(item, str) and (key != "id" or call):
                out[key] = ids.setdefault(item, f"#{len(ids) + 1}")
            else:
                out[key] = _walk(item, ids, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:  # a statement loop: recursion never inside a comprehension
            items.append(_walk(item, ids, depth + 1))
        return items
    return value


def normalise(request: Any) -> Any:
    """*request* with tool-call ids renumbered by first appearance."""
    return _walk(request, {}, 0)


def request_key(boundary: str, request: Any) -> str:
    """sha256 hex naming (boundary, normalised request)."""
    body = {"boundary": boundary, "request": normalise(request)}
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


def step_boundary(step: Any) -> str | None:
    """``model`` or ``tool:NAME`` for a recorded step; ``None`` for any other step."""
    kind = getattr(step.kind, "value", step.kind)
    if kind == "model":
        return "model"
    if kind == "tool":
        name = step.inputs.get("name") if isinstance(step.inputs, dict) else None
        return f"tool:{name}" if isinstance(name, str) and name else None
    return None


def parse_serve(text: str) -> list[str]:
    """``model,tool:NAME,...`` as a sorted list of boundaries; ValueError when malformed."""
    found: set[str] = set()
    for part in (item.strip() for item in text.split(",")):
        if part == "model" or (part.startswith("tool:") and len(part) > 5 and "," not in part):
            found.add(part)
        else:
            raise ValueError(f"--serve-recorded takes model or tool:NAME, not {part!r}")
    return sorted(found)


class Pool:
    """The recorded steps of the served boundaries, keyed by request, served once each."""

    def __init__(self, source: Any, serve: list[str]) -> None:
        self.serve = frozenset(serve)
        self._queues: dict[str, deque[Any]] = {}
        for step in source.steps:
            boundary = step_boundary(step)
            if boundary is None or not self.covers(boundary):
                continue
            key = request_key(boundary, step.inputs)
            self._queues.setdefault(key, deque()).append(step)

    def covers(self, boundary: str) -> bool:
        return boundary in self.serve

    def take(self, boundary: str, request: Any) -> tuple[str, Any]:
        """(request key, the recorded step) for *request*; :class:`Unmatched` when none."""
        key = request_key(boundary, request)
        queue = self._queues.get(key)
        if not queue:
            raise Unmatched(
                f"{boundary}: no unserved recorded step matches request {key[:12]} "
                "(mixed replay never falls back to a nearest match)"
            )
        return key, queue.popleft()

    def peek(self, boundary: str, request: Any) -> Any | None:
        queue = self._queues.get(request_key(boundary, request))
        return queue[0] if queue else None


__all__ = ["ID_KEYS", "Pool", "Unmatched", "normalise", "parse_serve", "request_key",
           "step_boundary"]  # fmt: skip
