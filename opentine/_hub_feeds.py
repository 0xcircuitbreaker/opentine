"""Checkpointed feeds and remembered delistings for ``tine hub index`` (0.99.10).

A plain hub feed file (``tine hub records``) is a list of signed records with
nothing that says what it used to hold, so a later copy that simply omits a
delisting would bring the listing back (the delist-replay gap). Two things
close it:

* a **checkpointed feed**, a ``tine feed show`` snapshot, is read through the
  feed checkpoint code (:mod:`opentine._feed_check`): its log key must be
  pinned (``--log-vkey``, a ``tine feed subscribe`` of that origin, or an
  earlier hub read), must not be an optimizer key, and the snapshot must be
  self-consistent and extend the checkpoint this hub accepted before. A forked,
  rolled-back, truncated, inconsistent, unpinned or optimizer-signed feed is
  refused and reported (:func:`read_snapshots`); its records are not used and
  the hub's state for it does not move;
* every **delisting** the hub has read from any feed is remembered in
  ``.tine/hub-feeds/delists.json`` (:func:`remember`) and applied on every later
  build, so no feed can drop one by leaving it out. The remembered payloads are
  re-verified by :func:`opentine._hub_index.build` like any other record.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

from opentine import _feed_check, _json_shallow
from opentine import _hub_records as hr
from opentine._feed import SNAPSHOT, FeedError
from opentine.kernel import canonical_json
from opentine.repository._paths import atomic_bytes

FOLDER = "hub-feeds"
MAX_DELISTS = 100_000


def is_snapshot(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("schema") == SNAPSHOT


def _state_path(store: Path, origin: str) -> Path:
    return Path(store) / FOLDER / (hashlib.sha256(origin.encode("utf-8")).hexdigest() + ".json")


def _load(path: Path) -> dict[str, Any] | None:
    try:
        data = _json_shallow.loads_file(path.read_bytes())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("vkey"), str) else None


def _pinned(store: Path, origin: str, log_vkeys: dict[str, str]) -> tuple[str | None, Any]:
    """``(log vkey, the hub's last accepted state)`` for *origin*."""
    from opentine._feed_subscribe import FOLDER as SUBS

    seen = _load(_state_path(store, origin))
    subscribed = _load(Path(store) / SUBS / _state_path(store, origin).name)
    pin = log_vkeys.get(origin) or (seen or {}).get("vkey") or (subscribed or {}).get("vkey")
    return pin, seen


def _optimizer(store: Path, vkey: str) -> bool:
    from opentine._key_roles import OPTIMIZER
    from opentine._key_roles_pin import resolve
    from opentine._signing_pins import key_fingerprint
    from opentine.repository._tlog_note import parse_vkey

    roles = resolve(store).get("roles") or {}
    return key_fingerprint(parse_vkey(vkey)[1]) in set(roles.get(OPTIMIZER, []))


def check(store: Path, raw: bytes, log_vkeys: dict[str, str]) -> list[dict[str, Any]]:
    """The hub records a checkpointed feed carries; FeedError if it is refused."""
    data = _feed_check.parse(raw)
    origin = data["origin"]
    vkey, seen = _pinned(store, origin, log_vkeys)
    if vkey is None:
        raise FeedError("hub.feed-unpinned", f"{origin}: the feed's log key is not pinned "
                        "(--log-vkey, or tine feed subscribe it first)")  # fmt: skip
    if seen is not None and seen["vkey"] != vkey or data["vkey"] != vkey:
        raise FeedError("feed.key-changed", f"{origin}: the log key is not the pinned one")
    try:
        optimizer = _optimizer(store, vkey)
    except ValueError as exc:
        raise FeedError("feed.malformed", f"{origin}: the log key is malformed") from exc
    if optimizer:
        raise FeedError("hub.feed-optimizer", f"{origin}: the feed is signed by an optimizer key")
    opened = _feed_check.open_snapshot(data, vkey)
    _feed_check.extends(seen, opened)
    found = []
    for oid in opened["entries"]:
        try:
            payload = _feed_check.entry_payload(opened, oid)
        except FeedError:
            continue  # not a hub record this feed can show; build() ignores it anyway
        claim = payload.get("claim")
        if isinstance(claim, dict) and claim.get("convention") in hr.CONVENTIONS:
            found.append(payload)
    state = {"origin": origin, "vkey": vkey, "size": opened["size"],
             "root": base64.b64encode(opened["root"]).decode("ascii")}  # fmt: skip
    atomic_bytes(_state_path(store, origin), canonical_json(state) + b"\n")
    return found


def read_snapshots(
    store: Path | None, snapshots: list[tuple[Path, bytes]], log_vkeys: dict[str, str]
) -> tuple[list[dict[str, Any]], list[str]]:
    """``(hub record payloads, one "PATH: code: detail" line per refused feed)``."""
    payloads: list[dict[str, Any]] = []
    refused: list[str] = []
    for path, raw in snapshots:
        try:
            if store is None:
                raise FeedError("hub.feed-unpinned", "a checkpointed feed needs a repository")
            payloads += check(store, raw, log_vkeys)
        except FeedError as exc:
            refused.append(f"{Path(path).as_posix()}: {exc.code}: {exc}")
    return payloads, refused


def _delists_path(store: Path) -> Path:
    return Path(store) / FOLDER / "delists.json"


def remembered(store: Path | None) -> list[dict[str, Any]]:
    """Every delisting this hub has read from a feed (unverified; build() checks them)."""
    if store is None:
        return []
    try:
        data = _json_shallow.loads_file(_delists_path(store).read_bytes())
    except (OSError, ValueError):
        return []
    return [p for p in data.values() if isinstance(p, dict)] if isinstance(data, dict) else []


def remember(store: Path | None, payloads: list[dict[str, Any]], trusted: set[str]) -> None:
    """Keep each verifying delisting in *payloads* signed by a *trusted* key, for good.

    Only a pinned publisher's or moderator's delisting can ever apply, so no
    other key can grow this memory (or exhaust :data:`MAX_DELISTS`).
    """
    if store is None:
        return
    held = {hr.digest(p): p for p in remembered(store)}
    for payload in payloads:
        claim, signer = hr.opened(payload)
        if claim is not None and claim["convention"] == hr.DELIST and signer in trusted:
            held.setdefault(hr.digest(payload), payload)
    if len(held) > MAX_DELISTS:
        raise hr.HubError("hub.too-large", f"more than {MAX_DELISTS} remembered delistings")
    if held:
        atomic_bytes(_delists_path(store), canonical_json(held) + b"\n")


__all__ = ["FOLDER", "check", "is_snapshot", "read_snapshots", "remember", "remembered"]
