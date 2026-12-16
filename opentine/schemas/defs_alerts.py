"""JSON Schema for ``tine alert ACTION --json`` (0.49), ``tine gc --sweep-expired
--json`` (0.52) and the ``gc.auto`` stderr line (0.99.13).

Only the command's output: an alert delivery is a ``tine-webhook/1`` body (its
``alert`` member rides in that open envelope) or an OTLP log record, so this
adds no object kind or wire format.
"""

from __future__ import annotations

from typing import Any

from opentine.schemas.defs import BOOL, STR, closed, doc, open_, opt

_TRIGGER = {"enum": ["verify.failed", "policy.denied", "cost.threshold", "witness.disagreement",
                     "score.regression", "taint.recorded", "monitor.verdict",
                     "promote.decision", "protected-surface.failed"]}  # fmt: skip
_NAME = {"type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"}
_NUM = {"type": "number"}
_COUNT = {"type": "integer", "minimum": 0}
_RULE = closed(["name", "on", "threshold", "webhook", "otlp", "allow_private"], {
    "name": _NAME, "on": _TRIGGER, "threshold": opt(_NUM), "webhook": opt(STR),
    "otlp": opt(STR), "allow_private": BOOL})  # fmt: skip
_DELIVERY = open_(["sink", "target", "outcome"], {
    "sink": {"enum": ["webhook", "otlp"]}, "target": STR,
    "outcome": {"enum": ["delivered", "failed", "dry-run"]},
    "status": {"type": ["integer", "string"]}, "attempts": {"type": "integer", "minimum": 1},
    "delivery": STR, "detail": STR})  # fmt: skip
_ALERT = closed(
    ["rule", "on", "subject", "detail", "value", "threshold", "test", "deliveries"],
    {
        "rule": _NAME,
        "on": _TRIGGER,
        "subject": opt(STR),
        "detail": STR,
        "value": opt(_NUM),
        "threshold": opt(_NUM),
        "test": BOOL,
        "deliveries": {"type": "array", "items": _DELIVERY},
    },
)

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-alert-1": doc("tine-cli-alert-1", "tine alert ACTION --json",
        "Every `tine alert` action. `add`: the stored `rule`; `list`: `rules` and "
        "`webhook_key` (kid, alg, public_key: pin it in the receiver; absent until the first "
        "webhook delivery creates the key, which `list` never does); `remove`: the remaining "
        "`rules`; `test`: the `event` evaluated (id, kind) and one `alerts` entry per rule it "
        "tripped (or, with --always, a `test: true` alert per other rule), each with its "
        "`deliveries`; `scan` (0.94): the loop `findings` read from the records, how many "
        "were `already_delivered` (ledger entries that verify) and the `alerts` sent. "
        "`ok` is false, and the command exits 1, when a delivery failed.",
        open_(["command", "action", "ok"], {
            "command": {"const": "alert"},
            "action": {"enum": ["add", "list", "remove", "test", "scan"]},
            "findings": _COUNT, "already_delivered": _COUNT,
            "ok": BOOL, "rule": _RULE, "rules": {"type": "array", "items": _RULE},
            "webhook_key": closed(["kid", "alg", "public_key"], {
                "kid": {"type": "string", "pattern": "^ed25519:[0-9a-f]{16}$"},
                "alg": {"const": "ed25519"}, "public_key": STR}),
            "event": open_(["id", "kind"], {"id": opt(STR), "kind": opt(STR)}),
            "alerts": {"type": "array", "items": _ALERT}})),
    "tine-cli-gc-1": doc("tine-cli-gc-1", "tine gc --sweep-expired --json",
        "`tine gc --sweep-expired`: the object `store` swept (`filesystem` keeps no chunks), "
        "one `tenants` row per tenant (`chunks` stored, `swept` expired orphans removed, "
        "`retained` orphans still inside retention or held, `live` orphans an upload claimed "
        "while sweeping) and the total `swept`. Plain `tine gc --json` keeps its 0.11 shape.",
        open_(["command", "action", "store", "tenants", "swept"], {
            "command": {"const": "gc"}, "action": {"const": "sweep-expired"}, "store": STR,
            "tenants": {"type": "array", "items": closed(
                ["tenant", "chunks", "swept", "retained", "live"], {
                    "tenant": STR, "chunks": _COUNT, "swept": _COUNT, "retained": _COUNT,
                    "live": _COUNT})},
            "swept": _COUNT})),
    "tine-cli-auto-gc-1": doc("tine-cli-auto-gc-1", "gc.auto report (stderr, --json)",
        "After a command that moved a ref, `gc.auto` (0.99.13) counted at least `threshold` "
        "loose objects (`loose`, counting stopped at the threshold) in `repo`. `ran` says "
        "whether a gc packed them (`packed`, `disk_before`, `disk_after`); otherwise "
        "`skipped` says why: `locked` (another gc held the lock), `storage-version` (a "
        "version-1 repository is never upgraded silently) or `failed`. One line per "
        "repository on stderr; the command's stdout document is unchanged.",
        closed(["auto_gc", "schema"], {
            "schema": {"const": "tine-cli-auto-gc-1"},
            "auto_gc": closed(["repo", "threshold", "loose", "ran"], {
                "repo": STR, "threshold": {"type": "integer", "minimum": 1}, "loose": _COUNT,
                "ran": BOOL, "skipped": {"enum": ["locked", "storage-version", "failed"]},
                "packed": _COUNT, "disk_before": _COUNT, "disk_after": _COUNT})})),
}  # fmt: skip

COMMAND_SCHEMAS: dict[str, str] = {"alert": "tine-cli-alert-1", "gc": "tine-cli-gc-1"}

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
