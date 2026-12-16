"""Minimal tracing for storage contention (0.99.13, CRIT-4).

Every opentine logger lives under the ``opentine`` hierarchy, which carries a
``NullHandler`` so a library user sees nothing unless they configure logging.
Trace events go to the ``opentine.trace`` logger at DEBUG, and, when
``OPENTINE_TRACE`` is set, also as one JSON object per line:

* ``OPENTINE_TRACE=1`` writes to stderr;
* any other non-empty value (except ``0``) is an absolute file path, appended
  to; a relative path is ignored (each process would resolve it against its own
  working directory), and the file is opened without blocking, so a FIFO with
  no reader is skipped rather than waited on while a ref lock is held.

Event kinds (the ``event`` field), each with ``pid`` and ``ts`` (Unix seconds):

* ``cas`` -- one ref compare-and-swap: ``ref``, ``outcome`` (``ok``,
  ``mismatch`` or ``contended``);
* ``lock_wait`` -- a contended lock, waited for: ``delay`` (seconds), ``attempt``;
  ``gave_up: true`` when the wait budget ran out;
* ``retry`` -- a rebasing ref update lost a round: ``ref``, ``attempt``,
  ``reason`` (``mismatch`` or ``contended``); ``gave_up: true`` on the round
  after which it stopped and raised;
* ``gc`` -- a gc finished: ``packed``, ``auto`` (``false``); an inline
  ``gc.auto`` reports ``auto: true`` (and only that one event) with ``ran``, ``packed`` if it
  ran and ``skipped`` if it did not.

Tracing never fails the traced operation: a sink that cannot be written is ignored.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import time
from collections.abc import Iterator

logging.getLogger("opentine").addHandler(logging.NullHandler())
LOG = logging.getLogger("opentine.trace")
ENV = "OPENTINE_TRACE"
KINDS = ("cas", "lock_wait", "retry", "gc")
_muted: set[str] = set()


@contextlib.contextmanager
def muted(kind: str) -> Iterator[None]:
    """Drop *kind* events inside the block (a caller that reports them itself)."""
    added = kind not in _muted
    _muted.add(kind)
    try:
        yield
    finally:
        if added:
            _muted.discard(kind)


def _append(sink: str, line: str) -> None:
    if not os.path.isabs(sink):
        return
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(sink, flags, 0o644)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)


def event(kind: str, **fields: object) -> None:
    """Emit one trace event of *kind* (one of :data:`KINDS`)."""
    if kind in _muted:
        return
    sink = os.environ.get(ENV, "")
    if not sink or sink == "0":
        if LOG.isEnabledFor(logging.DEBUG):
            LOG.debug("%s %s", kind, fields)
        return
    record = {"event": kind, "pid": os.getpid(), "ts": time.time(), **fields}
    line = json.dumps(record, sort_keys=True, default=str) + "\n"
    LOG.debug("%s %s", kind, fields)
    try:
        if sink == "1":
            stream = sys.stderr
            if stream is not None:  # pythonw.exe, a service, a detached daemon
                stream.write(line)
                stream.flush()
        else:
            _append(sink, line)
    except Exception:  # noqa: BLE001 - tracing never fails the traced operation
        pass


__all__ = ["ENV", "KINDS", "LOG", "event", "muted"]
