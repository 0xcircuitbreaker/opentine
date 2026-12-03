"""JSON Schemas for the 0.99 verified-results feed (``tine feed``, ``tine witness feed``).

``tine-cli-feed-1`` is the snapshot a publisher writes and a subscriber or
``tine serve`` reads: CLI output over the existing transparency log and
existing attestations, not a new object kind or a ``tine verify`` format.
``tine-cli-feed-ops-1`` covers the publish, cosign, push, subscribe, status
and witness outputs; ``tine-cli-feed-hub-1`` the hub index, a report and the
HF/EEE export (whose row field names are assumed, docs/EXPORTS.md).
"""

from __future__ import annotations

from typing import Any

from opentine._schema_defs import BOOL, INT, STR, closed, doc, open_, strs

_ATT = {"type": "string", "pattern": "^attestation:sha256:[0-9a-f]{64}$"}
_NULLSTR = {"type": ["string", "null"]}
_CODE = {"type": "string", "pattern": "^((feed|verdict|witness|hub|export)\\.[a-z-]+)?$"}
_VERDICT = closed(["verdict", "signer", "target", "claim", "status", "code", "detail"], {
    "verdict": _ATT, "signer": _NULLSTR, "target": _NULLSTR, "claim": {},
    "status": {"enum": ["federated", "pending", "rejected", "replayed"]},
    "code": _CODE, "detail": STR})  # fmt: skip
_WITNESS_ROW = open_(["witness", "code", "detail"], {"witness": STR, "fingerprint": STR,
                                                     "code": _CODE, "detail": STR})  # fmt: skip
_SOURCE = open_(["source", "origin", "ok", "code", "detail", "verdicts"], {
    "source": STR, "origin": _NULLSTR, "ok": BOOL, "code": _CODE, "detail": STR,
    "previous_size": INT, "size": INT, "tofu": BOOL, "witnesses": strs(),
    "refused_witnesses": {"type": "array", "items": _WITNESS_ROW},
    "verdicts": {"type": "array", "items": _VERDICT}})  # fmt: skip
_OPS_HEAD = {"schema": {"const": "tine-cli-feed-ops/1"}, "ok": BOOL}
_SUBSCRIBE = closed(["command", "schema", "ok", "quorum", "sources"], {
    **_OPS_HEAD, "command": {"const": "feed subscribe"}, "quorum": INT,
    "sources": {"type": "array", "items": _SOURCE}})  # fmt: skip
_STATUS = closed(["command", "schema", "ok", "feeds"], {
    **_OPS_HEAD, "command": {"const": "feed status"},
    "feeds": {"type": "array", "items": closed(["origin", "size", "listed", "witnesses",
                                                "verdicts"], {
        "origin": STR, "size": INT, "listed": BOOL, "witnesses": strs(),
        "verdicts": {"type": "object", "additionalProperties": INT}})}})  # fmt: skip
_PUBLISH = closed(["command", "schema", "ok", "origin", "added", "size", "listed"], {
    **_OPS_HEAD, "command": {"const": "feed publish"}, "origin": STR,
    "added": {"type": "array", "items": _ATT}, "size": INT, "listed": BOOL})  # fmt: skip
_COSIGN = closed(["command", "schema", "ok", "origin", "signatures", "stale"], {
    **_OPS_HEAD, "command": {"const": "feed cosign"}, "origin": STR, "signatures": INT,
    "stale": INT})  # fmt: skip
_PUSH = closed(["command", "schema", "ok", "stored", "origin", "size"], {
    **_OPS_HEAD, "command": {"const": "feed push"}, "stored": BOOL, "origin": STR,
    "size": INT})  # fmt: skip
_WITNESSED = closed(["command", "schema", "ok", "tier", "origin", "size", "previous_size",
                     "witness", "checkpoint"], {
    **_OPS_HEAD, "command": {"const": "witness feed"},
    "tier": {"enum": ["recomputed", "attested"]}, "origin": STR, "size": INT,
    "previous_size": INT, "witness": STR, "checkpoint": STR})  # fmt: skip
_SNAPSHOT = closed(["command", "schema", "origin", "vkey", "listed", "checkpoint", "entries",
                    "objects"], {
    "command": {"const": "feed show"}, "schema": {"const": "tine-cli-feed/1"},
    "origin": {"type": "string", "pattern": "^opentine\\.feed/[0-9a-f]{16}$"}, "vkey": STR,
    "listed": BOOL, "checkpoint": STR,
    "entries": {"type": "array", "maxItems": 4096, "items": _ATT},
    "objects": {"type": "object", "additionalProperties": STR}})  # fmt: skip
_HUB_HEAD = {"schema": {"const": "tine-cli-feed-hub/1"}, "ok": BOOL}
_HUB = closed(["command", "schema", "ok", "feeds", "delisted"], {
    **_HUB_HEAD, "command": {"const": "feed hub"}, "delisted": INT,
    "feeds": {"type": "array", "items": closed(["origin", "size", "witnesses", "verdicts"], {
        "origin": STR, "size": INT, "witnesses": strs(),
        "verdicts": {"type": "array", "items": closed(["verdict", "signer", "target", "claim"], {
            "verdict": _ATT, "signer": _NULLSTR, "target": _NULLSTR,
            "claim": {}})}})}})  # fmt: skip
_REPORT = closed(
    ["command", "schema", "ok", "delisted", "reason"],
    {**_HUB_HEAD, "command": {"const": "feed report"}, "delisted": STR, "reason": STR},
)
_EXPORT = closed(["command", "schema", "ok", "format", "assumed_fields", "results"], {
    **_HUB_HEAD, "command": {"const": "feed export"},
    "format": {"enum": ["hf-eval-results", "eee"]}, "assumed_fields": {"const": True},
    "results": {"type": "array", "items": {"type": "object"}}})  # fmt: skip

SCHEMAS: dict[str, dict[str, Any]] = {
    "tine-cli-feed-1": doc("tine-cli-feed-1", "tine feed show --json",
        "A verified-results feed snapshot (0.99): the feed log's signed checkpoint (with any "
        "witness cosignature lines), its verifier key, the entries (existing attestation ids, "
        "in log order) and each attestation's stored object bytes (base64). `listed` is the "
        "publisher's hub opt-in; feeds are private by default.", _SNAPSHOT),
    "tine-cli-feed-ops-1": doc("tine-cli-feed-ops-1",
        "tine feed publish|cosign|push|subscribe|status --json, tine witness feed --json",
        "Feed operations (0.99). `subscribe` reports one row per source: a log-level refusal "
        "(`feed.rollback`, `feed.fork`, `feed.truncated`, ...) or `feed.unreachable` for an "
        "offline source, else each verdict's status under this node's own trust list. All "
        "codes are command-level.",
        {"oneOf": [_SUBSCRIBE, _STATUS, _PUBLISH, _COSIGN, _PUSH, _WITNESSED]}),
    "tine-cli-feed-hub-1": doc("tine-cli-feed-hub-1",
        "tine feed hub|report|export --json",
        "The hub index of listed feeds' federated verdicts (deterministic, rebuilt from feed "
        "state), a report that delists a verdict, and the HF .eval_results / EEE export rows "
        "(field names assumed), each linking to its feed entry.",
        {"oneOf": [_HUB, _REPORT, _EXPORT]}),
}  # fmt: skip
COMMAND_SCHEMAS: dict[str, str] = {
    "feed show": "tine-cli-feed-1",
    **{f"feed {v}": "tine-cli-feed-ops-1" for v in ("publish", "cosign", "push", "subscribe",
                                                     "status")},
    "witness feed": "tine-cli-feed-ops-1",
    **{f"feed {v}": "tine-cli-feed-hub-1" for v in ("hub", "report", "export")},
}  # fmt: skip

__all__ = ["COMMAND_SCHEMAS", "SCHEMAS"]
