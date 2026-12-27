"""Tool errors an MCP client can branch on: the codes ``tine ... --json`` uses.

A failed call answers ``isError: true`` with one JSON text block, the object the
CLI prints (docs/CLI.md "Exit codes")::

    {"error": {"code": "not_found", "exit_code": 3, "message": ..., "reason": "run"}}

It is not ``structuredContent``: that has to follow the tool's ``outputSchema``.
"""

from __future__ import annotations

import json
from typing import Any

from opentine.commands import errors as _cli


class Refused(ValueError):
    """A request the trust model forbids over MCP: code ``refused``, with a *reason* slug."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class ToolFailure(ValueError):
    """A failure whose error object is already known (a command's own, usually)."""

    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(str(payload["error"].get("message", "the tool failed")))
        self.payload = payload


def usage(message: object) -> dict[str, Any]:
    return _cli.error_payload(message, _cli.USAGE)


def describe(exc: BaseException) -> dict[str, Any]:
    """The error object for *exc*: its own, or the CLI's classification of it."""
    if isinstance(exc, ToolFailure):
        return exc.payload
    message = str(exc) or type(exc).__name__
    if isinstance(exc, Refused):
        return _cli.error_payload(message, kind=_cli.REFUSED, reason=exc.reason)
    if isinstance(exc, FileNotFoundError) and message.startswith("Run not found"):
        return _cli.error_payload(message, _cli.NOT_FOUND, reason="run")
    code, kind, reason = _cli.classify(exc)
    return _cli.error_payload(message, code, kind=kind, reason=reason)


def _arguments(name: str, exc: Any) -> dict[str, Any]:
    """Field names and what is wrong with each; never the values (the caller's data)."""
    wrong = [f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in exc.errors()]
    return usage(f"{name}: " + "; ".join(wrong[:10]))


def payload_of(name: str, exc: BaseException) -> dict[str, Any]:
    """The error object behind an SDK ``ToolError`` for tool *name*."""
    cause: BaseException | None = exc
    while cause is not None:
        if isinstance(found := getattr(cause, "payload", None), dict):
            return found
        if hasattr(cause, "errors") and hasattr(cause, "error_count"):  # pydantic: bad arguments
            return _arguments(name, cause)
        cause = cause.__cause__
    return _cli.error_payload(f"{name} failed")


def text(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)


__all__ = ["Refused", "ToolFailure", "describe", "payload_of", "text", "usage"]
