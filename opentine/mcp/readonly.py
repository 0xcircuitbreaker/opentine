"""``tine mcp serve``: read-only by default; this module enforces it.

The Claude Code plugin (``tine plugins export``) starts that command from its
``.mcp.json``, and ``python -m opentine.mcp_server`` is held to the same rule.
Registration goes through an **allowlist** derived from the one tool registry
(:mod:`opentine.mcp.registry`): a tool without an entry is left out until it is
reviewed and listed, never exposed by default, and a tool annotated
``writes=True`` only with writes opted into -- so the model reading untrusted
run content cannot fork, resume, attest, evaluate or promote anything through
the default server.
"""

from __future__ import annotations

import functools
import os
from collections.abc import Callable
from typing import Any

from opentine.mcp.registry import exposed

READ_ONLY_TOOLS = exposed(allow_writes=False)
WRITE_MODE_TOOLS = exposed(allow_writes=True)


def is_sdk(server: Any) -> bool:
    """Whether *server* (perhaps inside a ``SafeErrors`` proxy) is an SDK server."""
    held = vars(server).get("_server", server)
    return any(base.__module__.startswith("mcp.server.") for base in type(held).__mro__)


class ReadOnlyTools:
    """An MCP server proxy that registers only the registry's tools for this mode.

    Read tools only (:data:`READ_ONLY_TOOLS`) unless ``allow_writes``; then the
    annotated write set as well (:data:`WRITE_MODE_TOOLS`), and nothing else.
    """

    def __init__(
        self, server: Any, *, allow_writes: bool = False, check: Callable[[], None] | None = None
    ) -> None:
        self._server = server
        self._allowed = WRITE_MODE_TOOLS if allow_writes else READ_ONLY_TOOLS
        self._check = check
        self.skipped: list[str] = []

    def _checked(self, function: Callable[..., Any]) -> Callable[..., Any]:
        if (check := self._check) is None:
            return function

        @functools.wraps(function)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            check()
            return function(*args, **kwargs)

        return wrapper

    def tool(self, *args: Any, **kwargs: Any) -> Callable[[Callable[..., Any]], Any]:
        def register(function: Callable[..., Any]) -> Callable[..., Any]:
            name = kwargs.get("name") or getattr(function, "__name__", "")
            if name not in self._allowed:
                self.skipped.append(name)
                return function
            if not is_sdk(self._server):  # a test double takes plain functions
                return self._server.tool(*args, **kwargs)(function)
            from opentine.mcp.outputs import annotations, typed

            kwargs.setdefault("annotations", annotations(name))
            return self._server.tool(*args, **kwargs)(typed(self._checked(function), name))

        return register

    def resource(self, *args: Any, **kwargs: Any) -> Callable[[Callable[..., Any]], Any]:
        register = self._server.resource(*args, **kwargs)  # resources only read
        return lambda function: register(self._checked(function))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._server, name)


#: Set to ``1`` to expose the write tools (fork, resume, attest, evaluate, ...).
ALLOW_WRITES_ENV = "OPENTINE_MCP_ALLOW_WRITES"


def writes_allowed(argv: list[str] | None = None) -> bool:
    """Write tools are opt-in: ``--allow-writes`` or ``OPENTINE_MCP_ALLOW_WRITES=1``.

    ``--read-only`` always wins, so an existing read-only configuration stays one.
    """
    if argv is not None and "--read-only" in argv:
        return False
    if argv is not None and "--allow-writes" in argv:
        return True
    return os.environ.get(ALLOW_WRITES_ENV, "").strip() == "1"


__all__ = [
    "ALLOW_WRITES_ENV",
    "READ_ONLY_TOOLS",
    "WRITE_MODE_TOOLS",
    "ReadOnlyTools",
    "writes_allowed",
]
