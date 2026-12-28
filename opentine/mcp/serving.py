"""The SDK server class with opentine's error contract, on SDK 1.x and 2.x.

* a failed call answers the coded error object of :mod:`opentine.mcp.errors`,
  without the SDK's "Error executing tool" prefix; arguments the input schema
  refuses are ``usage`` and name fields, never values;
* an unknown tool is a JSON-RPC error (-32602), as the specification asks;
* on stdio, a line that is not a JSON-RPC message is answered with -32700 (not
  JSON) or -32600 (not a request) and the connection goes on. The SDK drops it
  in silence, so a client that sent an id would wait for good. The same goes
  for a request whose id is ``null`` or no string or integer, which the SDK
  takes for a notification;
* when stdin ends, calls that are still running are answered before the server
  leaves (for at most ``DRAIN_SECONDS``): a write that happened is reported.
"""

from __future__ import annotations

import functools
import json
from typing import Any

from opentine.mcp.errors import payload_of, text, usage
from opentine.mcp.stopping import stoppable

#: How long the end of input waits for running calls; after that they are cancelled.
DRAIN_SECONDS = 30.0
#: Requests that stay open until the client leaves.
_OPEN_ENDED = frozenset({"subscriptions/listen"})
PARSE_ERROR, INVALID_REQUEST, INVALID_PARAMS = -32700, -32600, -32602


def _failed(modern: bool, tool_error: type, payload: dict[str, Any]) -> Any:
    if not modern:  # SDK 1.x answers isError with str(exception) as the text
        raise tool_error(text(payload)) from None
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(content=[TextContent(type="text", text=text(payload))], is_error=True)


def _unknown(modern: bool, tool_error: type, name: str) -> Any:
    from opentine.mcp.safety import clip

    message = f"Unknown tool: {clip(name, 128)}"
    if not modern:
        return _failed(modern, tool_error, usage(message))
    from mcp.shared.exceptions import MCPError

    raise MCPError(INVALID_PARAMS, message)


def _known(held: Any) -> Any:
    """*held* if it can be a request id, else ``None``."""
    if isinstance(held, str):  # a lone surrogate could not be written back
        return held if held.isascii() or held == held.encode("utf-8", "ignore").decode() else None
    return held if isinstance(held, int) and not isinstance(held, bool) else None


def _surrogate_id(line: Any) -> Any:
    """The id of a request pydantic calls "not JSON": one that holds a lone surrogate."""
    try:
        message = json.loads(line)
    except (RecursionError, TypeError, ValueError):
        return None
    return _known(message.get("id")) if isinstance(message, dict) else None


def refusal(exc: Exception) -> tuple[int, str, Any] | None:
    """``(code, message, id)`` for a line the SDK could not read; ``None`` for a blank one."""
    found = exc.errors() if hasattr(exc, "errors") else []
    for item in found:
        value = item.get("input")
        if item.get("type") == "json_invalid":
            blank = isinstance(value, str | bytes) and not value.strip()
            if (held := _surrogate_id(value)) is not None:
                return INVALID_REQUEST, "Invalid Request: a string is not valid Unicode", held
            return None if blank else (PARSE_ERROR, "Parse error: not JSON", None)
        if isinstance(value, dict) and ("jsonrpc" in value or "method" in value):
            return INVALID_REQUEST, "Invalid Request", _known(value.get("id"))
    return INVALID_REQUEST, "Invalid Request", None


class Pending:
    """The write stream, and the ids of requests that it has not answered yet."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self._ids: set[Any] = set()
        self._idle: Any = None

    def read(self, message: Any) -> None:
        method, held = getattr(message, "method", None), getattr(message, "id", None)
        if method == "notifications/cancelled":  # it may never be answered
            self._done((message.params or {}).get("requestId"))
        elif method is not None and held is not None and method not in _OPEN_ENDED:
            self._ids.add(held)

    def _done(self, held: Any) -> None:
        if isinstance(held, str | int):
            self._ids.discard(held)
        if not self._ids and self._idle is not None:
            self._idle.set()

    async def drained(self) -> None:
        import anyio

        self._idle = anyio.Event()
        self._done(None)
        with anyio.move_on_after(DRAIN_SECONDS):
            await self._idle.wait()

    async def send(self, item: Any) -> None:
        await self._inner.send(item)
        message = item.message
        if getattr(message, "method", None) is None:  # a result or an error
            self._done(message.id)

    async def __aenter__(self) -> Pending:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._inner.aclose()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class Answering:
    """A read stream that answers unreadable lines itself and yields only messages."""

    def __init__(self, inner: Any, write: Pending) -> None:
        self._inner, self._write = inner, write

    async def receive(self) -> Any:
        import anyio

        while True:
            try:
                item = await self._inner.receive()
            except anyio.EndOfStream:
                await self._write.drained()
                raise
            if isinstance(item, Exception):
                await self._answer(refusal(item))
                continue
            message = item.message
            method = getattr(message, "method", None)
            if method is None or hasattr(message, "id") or method.startswith("notifications/"):
                self._write.read(message)
                return item
            await self._answer((INVALID_REQUEST, "Invalid Request: no usable id", None))

    async def _answer(self, found: tuple[int, str, Any] | None) -> None:
        from mcp.shared.message import SessionMessage
        from mcp.types import ErrorData, JSONRPCError

        if found is not None:
            code, message, held = found
            error = JSONRPCError(
                jsonrpc="2.0", id=held, error=ErrorData(code=code, message=message)
            )
            await self._write.send(SessionMessage(error))

    def __aiter__(self) -> Answering:
        return self

    async def __anext__(self) -> Any:
        import anyio

        try:
            return await self.receive()
        except anyio.EndOfStream:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> Answering:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._inner.aclose()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def coded(base: type) -> type:
    """*base* (``MCPServer`` or ``FastMCP``) with the contract above."""
    modern = base.__module__.startswith("mcp.server.mcpserver")
    if modern:
        from mcp.server.mcpserver.exceptions import ToolError
    else:
        from mcp.server.fastmcp.exceptions import ToolError

    class OpentineServer(base):  # type: ignore[misc, valid-type]
        async def call_tool(self, name: str, arguments: dict[str, Any], *rest: Any, **more: Any):
            call = functools.partial(super().call_tool, name, arguments, *rest, **more)
            try:
                return await stoppable(call)
            except ToolError as exc:
                if exc.__cause__ is None and str(exc).startswith("Unknown tool"):
                    return _unknown(modern, ToolError, name)
                return _failed(modern, ToolError, payload_of(name, exc))

        async def run_stdio_async(self) -> None:
            server = getattr(self, "_lowlevel_server", None)
            if server is None:  # SDK 1.x tells the client about a bad line by itself
                return await super().run_stdio_async()
            from mcp.server.stdio import stdio_server

            async with stdio_server() as (read, write):
                options = server.create_initialization_options()
                pending = Pending(write)
                return await server.run(Answering(read, pending), pending, options)

    return OpentineServer


__all__ = ["Answering", "Pending", "coded", "refusal"]
