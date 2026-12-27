"""Stopping the work of a tool call whose client is gone.

A tool runs in a worker thread, which cannot be cancelled from outside: the SDK
waits for it whatever the client says. ``stoppable`` sets an event the moment the
call is cancelled (``notifications/cancelled``, or the connection ending), and
the parts of a tool that can take long ask for it: a wait for the one command
that runs at a time, and a ``query`` between two SQLite steps.
"""

from __future__ import annotations

import threading
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any

_EVENT: ContextVar[threading.Event | None] = ContextVar("opentine_mcp_stop", default=None)
#: How often a waiting call looks whether it was cancelled.
POLL_SECONDS = 0.05


class Stopped(RuntimeError):
    """The client cancelled this call; nobody reads the answer."""


def stopped() -> bool:
    event = _EVENT.get()
    return event is not None and event.is_set()


def acquire(lock: Any) -> None:
    """Take *lock*, giving up when the call is cancelled."""
    while not lock.acquire(timeout=POLL_SECONDS):
        if stopped():
            raise Stopped("the call was cancelled")
    if stopped():
        lock.release()
        raise Stopped("the call was cancelled")


async def _set_when_cancelled(event: threading.Event) -> None:
    import anyio

    try:
        await anyio.sleep_forever()
    finally:
        event.set()


async def stoppable(call: Callable[[], Awaitable[Any]]) -> Any:
    """``await call()``; :func:`stopped` turns true in its threads once it is cancelled."""
    import anyio

    event = threading.Event()
    token = _EVENT.set(event)
    failure: Exception | None = None
    result = None
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(_set_when_cancelled, event)
            try:
                result = await call()
            except Exception as exc:  # raised below, outside the group: it would wrap it
                failure = exc
            group.cancel_scope.cancel()
    finally:
        _EVENT.reset(token)
    if failure is not None:
        raise failure
    return result


__all__ = ["Stopped", "acquire", "stoppable", "stopped"]
