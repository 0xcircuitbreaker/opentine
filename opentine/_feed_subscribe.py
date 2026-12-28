"""Subscribing to feeds: ``tine feed subscribe|status`` (0.99).

Each source is a snapshot file or a ``tine serve`` tenant URL (``GET
<url>/feed``). Every source is checked on its own, so a node that is offline
(``feed.unreachable``) never blocks the others. For a reachable source:

1. the log key is the one pinned with ``--log-vkey`` for that origin, else the
   one this node saw first (trust on first use, reported); a changed key is
   ``feed.key-changed``;
2. the snapshot must be self-consistent and extend the last checkpoint this
   node accepted for the origin (:mod:`opentine._feed_check`): a rollback,
   fork or truncation is refused and the node's state does not move;
3. each entry's verdict is checked under this node's own trust list
   (:mod:`opentine._feed_trust`) and counted witnesses decide whether a
   trusted verdict is ``federated`` (at least ``--witnesses N``) or ``pending``.

A verdict already accepted from another feed is ``replayed`` there and counts
once. State lives in ``.tine/feed-subs/<sha256(origin)>.json``; it is a cache
of what this node accepted, rebuilt by subscribing again.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from opentine import _feed_check, _feed_origin, _feed_trust, _json_shallow
from opentine._feed import FeedError
from opentine.repository._paths import atomic_bytes

FOLDER = "feed-subs"
LOG_CODES = ("feed.malformed", "feed.bad-checkpoint", "feed.key-changed", "feed.truncated",
             "feed.forged", "feed.rollback", "feed.fork", "feed.replayed-entry")  # fmt: skip


def _state_path(store: Path, origin: str) -> Path:
    return Path(store) / FOLDER / (hashlib.sha256(origin.encode("utf-8")).hexdigest() + ".json")


def states(store: Path) -> list[dict[str, Any]]:
    folder = Path(store) / FOLDER
    rows = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            rows.append(_json_shallow.loads_file(path.read_bytes()))
        except (OSError, ValueError):
            continue
    return sorted(rows, key=lambda r: r.get("origin", ""))


def snapshot_path(store: Path, origin: str) -> Path:
    return _state_path(store, origin).with_suffix(".snapshot")


def _save(store: Path, state: dict[str, Any], raw: bytes) -> None:
    text = json.dumps(state, sort_keys=True, separators=(",", ":")) + "\n"
    atomic_bytes(snapshot_path(store, state["origin"]), raw)
    atomic_bytes(_state_path(store, state["origin"]), text.encode("utf-8"))


def fetch(source: str, token: str = "", opener: Any = None) -> bytes:
    """A snapshot's bytes from a file or a ``tine serve`` tenant URL; FeedError if offline."""
    limit = _feed_check.MAX_SNAPSHOT_BYTES
    try:
        if _feed_origin.is_url(source):
            import urllib.request

            request = urllib.request.Request(source.rstrip("/") + "/feed")
            _feed_origin.authorize(request, token)
            with (opener or _feed_origin.open_direct)(request, timeout=30) as response:
                return response.read(limit + 1)
        with open(source, "rb") as handle:
            return handle.read(limit + 1)
    except FeedError:
        raise
    except (OSError, ValueError) as exc:
        raise FeedError("feed.unreachable", f"{source}: {exc}") from exc


def _accepted_elsewhere(store: Path, origin: str) -> set[str]:
    return {v["verdict"] for s in states(store) if s["origin"] != origin
            for v in s.get("verdicts", []) if v["status"] == "federated"}  # fmt: skip


def check_source(store: Path, raw: bytes, *, log_vkeys: dict[str, str], witness_vkeys: list[str],
                 quorum: int) -> dict[str, Any]:  # fmt: skip
    """One source's row; FeedError for a log-level refusal (state unchanged)."""
    data = _feed_check.parse(raw)
    origin = data["origin"]
    path = _state_path(store, origin)
    seen = _json_shallow.loads_file(path.read_bytes()) if path.exists() else None
    vkey = log_vkeys.get(origin) or (seen or {}).get("vkey") or data["vkey"]
    if seen is not None and vkey != seen["vkey"]:
        raise FeedError("feed.key-changed", f"{origin}: the log key is not the one seen before")
    if data["vkey"] != vkey:
        raise FeedError("feed.key-changed", f"{origin}: the snapshot names another log key")
    opened = _feed_check.open_snapshot(data, vkey)
    previous = _feed_check.extends(seen, opened)
    accepted, refused = _feed_trust.witnesses(store, witness_vkeys)
    counted, duplicates = _feed_trust.count(opened["note"], accepted)
    keys, why = _feed_trust.verdict_keys(store)
    elsewhere = _accepted_elsewhere(store, origin)
    verdicts = [_verdict(opened, oid, keys, why, counted, quorum, elsewhere)
                for oid in opened["entries"]]  # fmt: skip
    state = {"origin": origin, "vkey": vkey, "size": opened["size"],
             "root": base64.b64encode(opened["root"]).decode("ascii"),
             "checkpoint": opened["note"].decode("utf-8"), "listed": data.get("listed") is True,
             "witnesses": counted, "verdicts": verdicts,
             "witness_vkeys": list(witness_vkeys), "quorum": quorum}  # fmt: skip
    if not any(v["code"] == "verdict.forged" for v in verdicts):  # a forgery replaces nothing
        _save(store, state, raw)
    return {"origin": origin, "ok": True, "code": "", "detail": "", "previous_size": previous,
            "size": opened["size"], "tofu": origin not in log_vkeys and seen is None,
            "witnesses": counted, "refused_witnesses": refused + duplicates,
            "verdicts": verdicts}  # fmt: skip


def _verdict(opened, oid, keys, why, counted, quorum, elsewhere) -> dict[str, Any]:
    row: dict[str, Any] = {"verdict": oid, "signer": None, "target": None, "claim": None}
    try:
        payload = _feed_check.entry_payload(opened, oid)
    except FeedError as exc:
        return {**row, "status": "rejected", "code": exc.code, "detail": str(exc)}
    row.update(signer=payload.get("signer"), target=payload.get("target_id"),
               claim=payload.get("claim"))  # fmt: skip
    status, code, detail = _feed_trust.check_verdict(payload, keys, why)
    if status == "trusted" and oid in elsewhere:
        status, code, detail = "replayed", "verdict.replayed", "already federated by another feed"
    elif status == "trusted" and len(counted) < quorum:
        status, code = "pending", "verdict.quorum"
        detail = f"{len(counted)} of {quorum} trusted witnesses cosigned"
    elif status == "trusted":
        status = "federated"
    return {**row, "status": status, "code": code, "detail": detail}


def subscribe(store: Path, sources: list[str], *, log_vkeys: dict[str, str] | None = None,
              witness_vkeys: list[str] | None = None, quorum: int = 1,
              token_env: str | None = None, source_tokens: list[str] | None = None,
              opener: Any = None) -> dict[str, Any]:  # fmt: skip
    held = _feed_origin.tokens(sources, token_env, source_tokens or [])
    rows = []
    for source in sources:
        try:
            where = _feed_origin.origin(source) if _feed_origin.is_url(source) else None
            raw = fetch(source, held.get(where, ""), opener)
            row = check_source(store, raw, log_vkeys=log_vkeys or {},
                               witness_vkeys=witness_vkeys or [], quorum=quorum)  # fmt: skip
        except FeedError as exc:
            row = {"origin": None, "ok": exc.code == "feed.unreachable", "code": exc.code,
                   "detail": str(exc), "verdicts": []}  # fmt: skip
        rows.append({"source": source, **row})
    bad = [r for r in rows if not r["ok"] or any(v["status"] == "rejected" for v in r["verdicts"])]
    return {"command": "feed subscribe", "schema": "tine-cli-feed-ops/1", "ok": not bad,
            "quorum": quorum, "sources": rows}  # fmt: skip


def status(store: Path) -> dict[str, Any]:
    feeds = []
    for state in states(store):
        counts: dict[str, int] = {}
        for verdict in state.get("verdicts", []):
            counts[verdict["status"]] = counts.get(verdict["status"], 0) + 1
        feeds.append({"origin": state["origin"], "size": state["size"],
                      "listed": state.get("listed", False), "witnesses": state.get("witnesses", []),
                      "verdicts": dict(sorted(counts.items()))})  # fmt: skip
    return {"command": "feed status", "schema": "tine-cli-feed-ops/1", "ok": True,
            "feeds": feeds}  # fmt: skip


__all__ = ["FOLDER", "LOG_CODES", "check_source", "fetch", "snapshot_path", "states", "status",
           "subscribe"]  # fmt: skip
