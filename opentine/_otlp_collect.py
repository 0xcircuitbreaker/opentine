"""Buffer live OTLP spans and log records into runs for ``tine serve --otlp``.

Nothing here parses OTLP: spans are read by
:func:`opentine.trace.otel_genai_events` and log records by
:func:`opentine.trace._otel_log_import.otel_log_events`, exactly as ``tine
import`` reads a file. This module only groups what arrives -- spans by
``traceId``, log records by session (or trace) -- and decides when a group is a
finished run: its root span arrived (a span is exported once it has ended), it
went quiet for the idle timeout, or the receiver is shutting down.

A finished group goes through the ``tine import`` write path (billing
distrusted, unpriced steps marked, recorded in a scratch repository) after
every free-form value is redacted, and the resulting run is handed to *save*.
"""

from __future__ import annotations

import tempfile
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from opentine.core import Run
from opentine.redaction import redact_text, redact_value
from opentine.trace._import_helpers import dictionary, first, otel_spans
from opentine.trace._otel_log_import import _SESSION_KEYS, log_records, otel_log_events
from opentine.trace._otel_values import attributes as decoded_attributes
from opentine.trace.importers import MAX_TRACE_EVENTS, otel_genai_events
from opentine.trace.schema import TraceEvent

#: Spans plus log records held, written or not. A request that does not fit is refused
#: whole (:class:`Full`), and the client sends it again.
MAX_PENDING = 200_000
#: Closed groups waiting to be written before requests are refused.
MAX_WAITING = 5000
#: Open traces and log sessions; one more closes the one that has been quiet the longest.
MAX_GROUPS = 1000
#: Runs one request writes before it is answered; later requests and the sweep write the rest.
MAX_RUNS_PER_REQUEST = 32
RETRY_AFTER = 5  # seconds a refused client waits
SPANS, LOGS = "otel-json", "otel-logs"


class Full(Exception):
    """The collector holds all it may; nothing of the request was taken."""


def _redacted(event: TraceEvent) -> TraceEvent:
    return replace(
        event,
        actor=redact_text(event.actor),
        inputs=redact_value(event.inputs),
        outputs=redact_value(event.outputs),
        attributes=redact_value(event.attributes),
    )


def write_run(events: list[TraceEvent], source_format: str, save: Callable[[Run], Any]) -> Any:
    """Record *events* like ``tine import`` does and pass the run to *save*."""
    from opentine._import_billing import distrust_source_billing, mark_unpriced
    from opentine._import_write import record
    from opentine.repo import Repo

    events = mark_unpriced(distrust_source_billing([_redacted(item) for item in events]))
    with tempfile.TemporaryDirectory(prefix="tine-otlp-") as scratch:
        repo = Repo.init(Path(scratch) / "otlp")
        run = repo.load_run(record(repo, events, "heads/main", None, source_format))
        return save(run)


def _log_key(record: dict[str, Any]) -> str:
    try:
        attributes = decoded_attributes(record)
    except (AttributeError, RecursionError, TypeError, ValueError):
        attributes = {}
    for key in _SESSION_KEYS:
        if attributes.get(key):
            return f"session:{attributes[key]}"
    trace = first(record, "traceId", "trace_id", default="")
    return f"trace:{trace}" if trace else "logs"


class OtlpCollector:
    """Thread-safe groups of pending spans/log records, flushed into runs."""

    def __init__(
        self,
        save: Callable[[Run], Any],
        *,
        idle: float = 30.0,
        report: Callable[[str], Any] = lambda message: None,
    ) -> None:
        self._save, self.idle, self._report = save, idle, report
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._seen: OrderedDict[tuple[str, str], float] = OrderedDict()  # quietest first
        self._done: deque[tuple[str, list[dict[str, Any]]]] = deque()  # closed, not yet written
        self._held = 0  # spans and records in _groups and _done
        self.saved: list[Any] = []

    def pending(self) -> int:
        with self._lock:
            return self._held

    def _add(self, key: tuple[str, str], item: dict[str, Any]) -> None:
        if key not in self._groups and len(self._groups) >= MAX_GROUPS:
            self._close(next(iter(self._seen)))
        group = self._groups.setdefault(key, [])
        group.append(item)
        self._seen[key] = time.monotonic()
        self._seen.move_to_end(key)
        self._held += 1
        if len(group) >= MAX_TRACE_EVENTS:
            self._close(key)

    def _close(self, key: tuple[str, str]) -> None:
        """No more joins *key*'s group: it waits to be written."""
        self._seen.pop(key, None)
        if items := self._groups.pop(key, None):
            self._done.append((key[0], items))

    def _take(self, count: int | None = None) -> list[tuple[str, list[dict[str, Any]]]]:
        """The closed groups that waited longest, at most *count*, to be written now."""
        some = len(self._done) if count is None else min(count, len(self._done))
        taken = [self._done.popleft() for _ in range(some)]
        self._held -= sum(len(items) for _, items in taken)
        return taken

    def _put(self, rows: Iterable[tuple[tuple[str, str] | None, dict[str, Any], bool]]) -> int:
        """Buffer ``(key, item, last)`` rows and write some runs; how many had no place.

        A client drops what an answer calls rejected and repeats a request that is
        refused, so only a row without a key, or past what an empty collector holds, is
        rejected.
        """
        rows = list(rows)
        kept = [(key, item, last) for key, item, last in rows if key is not None][:MAX_PENDING]
        with self._lock:
            crowded = self._held + len(kept) > MAX_PENDING or len(self._done) >= MAX_WAITING
            if self._held and crowded:
                for key in list(self._groups):
                    self._close(key)
                kept, full = [], True
            else:
                full = False
            for key, item, _ in kept:
                self._add(key, item)
            for key in dict.fromkeys(key for key, _, last in kept if last):
                self._close(key)
            batches = self._take(MAX_RUNS_PER_REQUEST)
        self._write(batches)
        if full:
            raise Full("too many spans and log records are waiting to be written")
        return len(rows) - len(kept)

    def add_spans(self, document: Any) -> int:
        """Buffer a ``/v1/traces`` body; the count of spans rejected (no traceId)."""

        def rows() -> Iterator[tuple[tuple[str, str] | None, dict[str, Any], bool]]:
            for span in otel_spans(document):
                trace = str(first(span, "traceId", "trace_id", default="") or "")
                # Without a parent it is the root: it has ended, so its run is done.
                root = not first(span, "parentSpanId", "parent_span_id", default="")
                yield (SPANS, trace) if trace else None, span, root

        return self._put(rows())

    def add_logs(self, document: Any) -> int:
        """Buffer a ``/v1/logs`` body, each record kept with its resource; how many were not."""

        def rows() -> Iterator[tuple[tuple[str, str] | None, dict[str, Any], bool]]:
            for resource in _resources(document):
                for record in log_records({"resourceLogs": [resource]}):
                    wrapped = {**resource, "scopeLogs": [{"logRecords": [record]}]}
                    yield (LOGS, _log_key(record)), {"resourceLogs": [wrapped]}, False

        return self._put(rows())

    def flush_idle(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            for key in [key for key, seen in self._seen.items() if now - seen >= self.idle]:
                self._close(key)
        self._drain()

    def flush_all(self) -> None:
        with self._lock:
            for key in list(self._groups):
                self._close(key)
        self._drain()

    def _drain(self) -> None:
        """Write what is closed, a few at a time: its room is free as it is written."""
        while batches := self._locked_take():
            self._write(batches)

    def _locked_take(self) -> list[tuple[str, list[dict[str, Any]]]]:
        with self._lock:
            return self._take(MAX_RUNS_PER_REQUEST or None)

    def _write(self, batches: list[tuple[str, list[dict[str, Any]]]]) -> None:
        for source_format, items in batches:
            try:
                events = otel_genai_events(items) if source_format == SPANS else None
                events = otel_log_events(items) if events is None else events
                if not events:
                    continue
                with self._write_lock:
                    self.saved.append(write_run(events, source_format, self._save))
            except (OSError, RecursionError, ValueError) as exc:
                self._report(f"OTLP batch dropped: {redact_text(str(exc))}")


def _resources(document: Any) -> list[dict[str, Any]]:
    resources = first(dictionary(document), "resourceLogs", "resource_logs", default=None)
    if isinstance(resources, list):
        return [item for item in resources if isinstance(item, dict)]
    return [{"scopeLogs": [document]}] if isinstance(document, dict) else []


__all__ = ["MAX_PENDING", "RETRY_AFTER", "Full", "OtlpCollector", "write_run"]
