"""Parse exported sandbox violation logs into normalised violations (0.97).

OpenTine runs no sandbox of its own (docs/SECURITY_MODEL.md). A sandbox that
ran an agent exports what it denied, and ``tine safety containment import-violations``
turns that export into signed containment evidence on the run
(:mod:`opentine._sandbox_violation_records`). Two export shapes are read:

``srt``         JSON lines, one event each: ``{"run", "time", "operation",
                "target", "decision"}``. Only ``decision: "deny"`` lines are
                violations (any decision but ``allow``/``deny``, or a repeated key, refuses the
                export); ``operation`` names the category by its prefix
                (``network-*``, ``file-*``, ``process-*``).
``agents-sdk``  one JSON object ``{"run_id", "events": [{"id", "type",
                "timestamp", "category", "resource", "detail"}]}``; only events of
                ``type: "sandbox.violation"`` are violations.

Every violation is ``{"format", "event", "at", "category", "operation",
"resource", "source_digest"}``: ``event`` is the export's own id (``line:N`` for
an srt line), and ``source_digest`` is ``sha256:`` of the canonical JSON of the
exported event, so an edited event is a different violation. Each event names
the run it came from; :func:`parse` returns those names and the caller refuses
an export that names another run. Exports are untrusted JSON
(:mod:`opentine._json_shallow`).
"""

from __future__ import annotations

import hashlib
from typing import Any

from opentine.kernel import canonical_json

FORMATS = ("srt", "agents-sdk")
CATEGORIES = ("network", "filesystem", "process", "other")
MAX_EVENTS = 100_000
_PREFIX = {"network": "network", "file": "filesystem", "process": "process"}


def _text(value: Any, name: str, where: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError(f"{where}: {name} is non-empty text")
    return value


def _digest(event: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(event)).hexdigest()


def _loads(raw: Any) -> Any:
    from opentine._json_shallow import loads, unique_pairs

    return loads(raw, object_pairs_hook=unique_pairs, parse_constant=_no_constant)


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def _srt(raw: bytes) -> tuple[list[dict[str, Any]], list[Any]]:
    out, runs = [], []
    lines = raw.decode("utf-8").split("\n")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        where = f"line {number}"
        event = _loads(line)
        if not isinstance(event, dict):
            raise ValueError(f"{where}: not a JSON object")
        if event.get("decision") not in ("allow", "deny"):
            raise ValueError(f"{where}: decision is allow or deny")
        if event["decision"] == "allow":
            continue
        operation = _text(event.get("operation"), "operation", where)
        out.append({"format": "srt", "event": f"line:{number}",
                    "at": _text(event.get("time"), "time", where),
                    "category": _PREFIX.get(operation.split("-", 1)[0], "other"),
                    "operation": operation,
                    "resource": _text(event.get("target"), "target", where),
                    "source_digest": _digest(event)})  # fmt: skip
        runs.append(event.get("run"))
    return out, runs


def _agents_sdk(raw: bytes) -> tuple[list[dict[str, Any]], list[Any]]:
    doc = _loads(raw)
    events = doc.get("events") if isinstance(doc, dict) else None
    if not isinstance(events, list):
        raise ValueError("an agents-sdk export is {run_id, events: [...]}")
    out = []
    for index, event in enumerate(events):
        where = f"event {index}"
        if not isinstance(event, dict):
            raise ValueError(f"{where}: not a JSON object")
        if event.get("type") != "sandbox.violation":
            continue
        category = event.get("category")
        out.append({"format": "agents-sdk", "event": _text(event.get("id"), "id", where),
                    "at": _text(event.get("timestamp"), "timestamp", where),
                    "category": category if category in CATEGORIES else "other",
                    "operation": _text(event.get("detail"), "detail", where),
                    "resource": _text(event.get("resource"), "resource", where),
                    "source_digest": _digest(event)})  # fmt: skip
    return out, [doc.get("run_id")] * len(out)


def parse(fmt: str, raw: bytes) -> tuple[list[dict[str, Any]], list[Any]]:
    """``(violations, the run each one names)`` for an export of format *fmt*."""
    if fmt not in FORMATS:
        raise ValueError(f"--format is one of {', '.join(FORMATS)}")
    found, runs = (_srt if fmt == "srt" else _agents_sdk)(raw)
    if len(found) > MAX_EVENTS:
        raise ValueError(f"an export holds at most {MAX_EVENTS} violations")
    return found, runs


def mark(violation: dict[str, Any]) -> str:
    """``sha256:`` of the canonical normalised violation: its identity on the run."""
    return _digest(violation)


__all__ = ["CATEGORIES", "FORMATS", "mark", "parse"]
