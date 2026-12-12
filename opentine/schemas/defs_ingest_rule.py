"""JSON Schemas for ingest scoring rules (0.94).

``tine-cli-ingest-rule-1`` is the ``tine ingest rule add|run|verify|list --json``
output. ``opentine-ingest-rule-1`` and ``opentine-ingest-rule-verdict-1`` are
the ``value`` of an existing ``annotation`` on a stream's anchor blob: claim
conventions, not object kinds (docs/INGEST.md).
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, FPR, INT, NUM, STR, TIME, closed, doc, opt

_ANN = {"type": "string", "pattern": "^annotation:sha256:[0-9a-f]{64}$"}
_STREAM = {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"}
_HEAD = {"schema": {"const": "tine-cli-ingest-rule/1"}}
_RULE_KEYS = ["convention", "name", "stream", "scorer", "closure", "policy", "policy_digest",
              "from_seq", "floor", "max_drop", "issued_at"]  # fmt: skip
_RULE_PROPS = {
    "convention": {"const": "opentine.ingest-rule/1"}, "name": _STREAM, "stream": _STREAM,
    "scorer": STR, "closure": opt(FPR), "policy": _ANN, "policy_digest": FPR, "from_seq": INT,
    "floor": opt(NUM), "max_drop": opt(NUM), "issued_at": TIME}  # fmt: skip
_UNIT = closed(["run", "indices", "score"], {
    "run": STR, "indices": {"type": "array", "items": INT}, "score": opt(NUM)})  # fmt: skip
VERDICT_VALUE = closed(
    ["convention", "rule", "rule_digest", "stream", "batch", "batch_seq", "policy_digest",
     "units_digest", "scorer", "runs", "mean", "previous", "at"], {
        "convention": {"const": "opentine.ingest-rule-verdict/1"}, "rule": _ANN,
        "rule_digest": FPR, "stream": _STREAM, "batch": _ANN, "batch_seq": INT,
        "policy_digest": FPR, "units_digest": FPR,
        "scorer": closed(["version", "closure"], {"version": STR, "closure": opt(FPR)}),
        "runs": {"type": "array", "items": _UNIT}, "mean": opt(NUM), "previous": opt(_ANN),
        "at": TIME})  # fmt: skip
_FINDING = closed(["level", "code", "verdict", "message"], {
    "level": {"enum": ["fail", "advisory"]}, "code": STR, "verdict": opt(_ANN),
    "message": STR})  # fmt: skip
_POINT = closed(["verdict", "batch_seq", "mean", "units", "unscored"], {
    "verdict": _ANN, "batch_seq": INT, "mean": opt(NUM), "units": INT,
    "unscored": INT})  # fmt: skip
_REPORT = closed(["rule", "name", "stream", "roles", "batches", "scored", "pending", "series",
                  "ok", "findings"], {
    "rule": _ANN, "name": _STREAM, "stream": _STREAM,
    "roles": {"enum": ["pinned", "unpinned", "absent"]}, "batches": INT, "scored": INT,
    "pending": INT, "series": {"type": "array", "items": _POINT}, "ok": BOOL,
    "findings": {"type": "array", "items": _FINDING}})  # fmt: skip
_ROW = closed(["id", "batch", "batch_seq", "units", "mean"], {
    "id": _ANN, "batch": _ANN, "batch_seq": INT, "units": INT, "mean": opt(NUM)})  # fmt: skip
_LISTED = closed(["id", "name", "stream", "scorer", "from_seq"], {
    "id": _ANN, "name": _STREAM, "stream": _STREAM, "scorer": STR, "from_seq": INT})  # fmt: skip
_SHAPES = [
    closed(["command", "schema", "rule"], {
        **_HEAD, "command": {"const": "ingest rule add"},
        "rule": closed(["id", "digest", *_RULE_KEYS], {"id": _ANN, "digest": FPR,
                                                       **_RULE_PROPS})}),
    closed(["command", "schema", "rule", "verdicts"], {
        **_HEAD, "command": {"const": "ingest rule run"}, "rule": _ANN,
        "verdicts": {"type": "array", "items": _ROW}}),
    closed(["command", "schema", "report"], {
        **_HEAD, "command": {"const": "ingest rule verify"}, "report": _REPORT}),
    closed(["command", "schema", "rules"], {
        **_HEAD, "command": {"const": "ingest rule list"},
        "rules": {"type": "array", "items": _LISTED}}),
]  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-ingest-rule-1": doc("tine-cli-ingest-rule-1", "tine ingest rule ... --json",
        "Ingest scoring rules. `add` signs and holds a rule bound to the stream's signed "
        "sampling policy; `run` scores every pending batch with the isolated scorer and "
        "lists the verdicts written; `verify` recomputes each batch's sampled units and "
        "reports findings and the per-batch mean scores; `list` lists held rules.",
        {"anyOf": _SHAPES}),
    "opentine-ingest-rule-1": doc("opentine-ingest-rule-1",
        "opentine.ingest-rule/1 annotation value",
        "A signed scoring rule: one isolated scorer bound to one ingest stream under a "
        "pinned sampling policy, with optional regression bounds. A claim convention on an "
        "existing annotation, not an object kind.", closed(_RULE_KEYS, _RULE_PROPS)),
    "opentine-ingest-rule-verdict-1": doc("opentine-ingest-rule-verdict-1",
        "opentine.ingest-rule-verdict/1 annotation value",
        "One scored batch: a score for every sampled unit, the units digest, the scorer "
        "closure and the mean. A claim convention on an existing annotation, not an object "
        "kind.", VERDICT_VALUE),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    f"ingest rule {verb}": "tine-cli-ingest-rule-1" for verb in ("add", "run", "verify", "list")
}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS", "VERDICT_VALUE"]
