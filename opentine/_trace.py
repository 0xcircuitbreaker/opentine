"""Minimal tracing for storage contention (0.99.13, CRIT-4).

Every opentine logger lives under the ``opentine`` hierarchy, which carries a
``NullHandler`` so a library user sees nothing unless they configure logging.
Trace events go to the ``opentine.trace`` logger at DEBUG, and, when
``OPENTINE_TRACE`` is set, also as one JSON object per line:

* ``OPENTINE_TRACE=1`` writes to stderr;
* any other non-empty value (except ``0``) is a file path, appended to.

Event kinds (the ``event`` field), each with ``pid`` and ``ts`` (Unix seconds):

* ``cas`` -- one ref compare-and-swap: ``ref``, ``outcome`` (``ok``,
  ``mismatch`` or ``contended``);
* ``lock_wait`` -- a contended lock, waited for: ``delay`` (seconds), ``attempt``;
  ``gave_up: true`` when the wait budget ran out;
* ``retry`` -- a rebasing ref update lost a round: ``ref``, ``attempt``,
  ``reason`` (``mismatch`` or ``contended``);
* ``gc`` -- a gc finished: ``packed``, ``auto`` (``false``); an inline
  ``gc.auto`` reports ``auto: true`` with ``ran`` and, if it did not, ``skipped``.

Tracing never fails the traced operation: a sink that cannot be written is ignored.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time

logging.getLogger("opentine").addHandler(logging.NullHandler())
LOG = logging.getLogger("opentine.trace")
ENV = "OPENTINE_TRACE"
KINDS = ("cas", "lock_wait", "retry", "gc")


def event(kind: str, **fields: object) -> None:
    """Emit one trace event of *kind* (one of :data:`KINDS`)."""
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
            sys.stderr.write(line)
            sys.stderr.flush()
        else:
            with open(sink, "a", encoding="utf-8") as handle:
                handle.write(line)
    except (OSError, ValueError):
        pass


__all__ = ["ENV", "KINDS", "LOG", "event"]
