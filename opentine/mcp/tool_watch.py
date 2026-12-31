"""Every tool definition a server shows a client, compared as it arrives (``--tool-defs block``).

:class:`~opentine.mcp.tool_pins.ToolPins` compares complete listings that answer a
known request. A client may use a page before the last one arrives, and SDKs differ in
which ids they take for an answer, so :class:`ToolWatch` does not ask what a message
answers: any ``result`` with ``tools`` in it counts, page by page. Each name is pinned
to the first definition seen for it while the session's first listing is open; a
different definition, or a new name after that, stays refused for the session.

A line that parsers could read in different ways (duplicate or differently cased
envelope keys, a tool with no name) is not relayed: the client might see a definition
the watch did not.
"""

from __future__ import annotations

import threading
from typing import Any

from opentine.mcp.tool_pins import CHANGED, UNPINNED, _Dup, loads, tool_def_digest

_ENVELOPE = ("jsonrpc", "id", "method", "params", "result", "error")
_LISTING = ("tools", "nextCursor")


def ambiguous(value: dict[str, Any], names: tuple[str, ...]) -> bool:
    """Whether *value* holds one of *names* twice, or spelled in another case."""
    folded = {name.casefold(): name for name in names}
    if isinstance(value, _Dup):
        keys = [key for key, _ in value.pairs if key.casefold() in folded]
        if len(set(keys)) != len(keys):
            return True
    return any(folded.get(key.casefold(), key) != key for key in value)


class ToolWatch:
    def __init__(self) -> None:
        self.first: dict[str, str] = {}
        self.changed: dict[str, str] = {}
        self._open = True
        self._lock = threading.Lock()

    def asked(self, params: Any) -> None:
        """The client asks for a listing: one that starts over ends the first."""
        with self._lock:
            if self.first and not (isinstance(params, dict) and params.get("cursor")):
                self._open = False

    def server_line(self, raw: bytes) -> str | None:
        """Take a server line; why it must not reach the client, or ``None``."""
        try:
            message = loads(raw)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return "it is not JSON this proxy can read"
        for item in message if isinstance(message, list) else [message]:
            if not isinstance(item, dict):
                return "it is not a JSON-RPC message"
            result = item.get("result")
            if ambiguous(item, _ENVELOPE):
                return "its keys can be read in more than one way"
            if isinstance(result, dict):
                if ambiguous(result, _LISTING):
                    return "its tool list can be read in more than one way"
                if "tools" in result and (reason := self._listed(result)):
                    return reason
        return None

    def _listed(self, result: dict[str, Any]) -> str | None:
        tools = result["tools"]
        if not isinstance(tools, list) or not all(
            isinstance(tool, dict) and isinstance(tool.get("name"), str)
            and not ambiguous(tool, ("name",)) for tool in tools
        ):  # fmt: skip
            return "its tool list is malformed"
        with self._lock:
            for tool in tools:
                name, digest = tool["name"], tool_def_digest(tool)
                pinned = self.first.setdefault(name, digest) if self._open else self.first.get(name)
                if pinned != digest:
                    self.changed.setdefault(name, UNPINNED if pinned is None else CHANGED)
            if not result.get("nextCursor"):
                self._open = False
        return None

    def refusal(self, name: Any) -> str | None:
        with self._lock:
            return self.changed.get(name) if isinstance(name, str) else UNPINNED


__all__ = ["ToolWatch", "ambiguous"]
