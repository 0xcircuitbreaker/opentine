"""Checking a feed snapshot against what a node saw before (0.99).

A snapshot is untrusted JSON (parsed through :mod:`opentine._json_shallow`).
:func:`open_snapshot` checks it on its own: the checkpoint is signed by the
log key, the entries are exactly ``size`` distinct attestation ids whose
Merkle root is the checkpoint's root, and every object's bytes hash to its
id. :func:`extends` then compares it with the last checkpoint a node accepted
for that origin and names a ``rollback`` (smaller), a ``fork`` (same size,
another root, or no RFC 9162 consistency proof from the old one) or a
``truncated`` feed (fewer entries than the checkpoint signs). The proof is
computed from the entries the snapshot carries (:func:`hashes`), so it checks
the same thing a tile mirror would.
"""

from __future__ import annotations

import base64
from typing import Any

from opentine import _json_shallow
from opentine._feed import MAX_ENTRIES, SNAPSHOT, FeedError
from opentine.repository import _tlog, _tlog_note, _tlog_proof

MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_OBJECT_BYTES = 1 << 20


def hashes(entries: list[bytes]) -> _tlog_proof.Hashes:
    """Subtree hashes of the tree over *entries*, from tiles built in memory."""
    tiles: dict[str, bytes] = {}
    for level, row in enumerate(_tlog.tile_levels([_tlog.leaf_hash(e) for e in entries])):
        for index, width in _tlog._tiles(len(row)):
            start = index * _tlog.TILE_WIDTH
            tiles[_tlog.tile_path(level, index, width)] = b"".join(row[start : start + width])

    def read(relative: str) -> bytes:
        if relative not in tiles:
            raise _tlog.LogError(f"tile {relative} is not in the snapshot")
        return tiles[relative]

    return _tlog_proof.Hashes(len(entries), read)


def parse(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise FeedError("feed.malformed", "the feed snapshot is too large")
    try:
        data = _json_shallow.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise FeedError("feed.malformed", f"the feed snapshot is not JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != SNAPSHOT:
        raise FeedError("feed.malformed", f"not a {SNAPSHOT} snapshot")
    for name, kind in (("origin", str), ("vkey", str), ("checkpoint", str), ("entries", list),
                       ("objects", dict)):  # fmt: skip
        if not isinstance(data.get(name), kind):
            raise FeedError("feed.malformed", f"the snapshot's {name} is missing or malformed")
    return data


def open_snapshot(data: dict[str, Any], vkey: str) -> dict[str, Any]:
    """``{origin, size, root, note, entries, objects}`` of a self-consistent snapshot."""
    note = data["checkpoint"].encode("utf-8")
    try:
        origin, size, root = _tlog_note.open_checkpoint(note, vkey)
    except _tlog.LogError as exc:
        raise FeedError("feed.bad-checkpoint", f"checkpoint: {exc}") from exc
    if origin != data["origin"]:
        raise FeedError("feed.bad-checkpoint", "the checkpoint names another feed")
    listed = data["entries"]
    if not all(isinstance(e, str) and e.startswith("attestation:sha256:") for e in listed):
        raise FeedError("feed.malformed", "a feed entry is not an attestation id")
    if len(listed) != len(set(listed)):
        raise FeedError("feed.replayed-entry", "an attestation id is in the feed twice")
    if len(listed) < size:
        raise FeedError("feed.truncated", f"the checkpoint signs {size} entries, "
                        f"the snapshot carries {len(listed)}")  # fmt: skip
    if len(listed) > min(size, MAX_ENTRIES):
        raise FeedError("feed.malformed", "the snapshot carries entries the checkpoint omits")
    raw = [e.encode("ascii") for e in listed]
    if _tlog.merkle_root([_tlog.leaf_hash(e) for e in raw]) != root:
        raise FeedError("feed.forged", "the entries do not match the signed checkpoint root")
    return {"origin": origin, "size": size, "root": root, "note": note, "entries": listed,
            "raw": raw, "objects": data["objects"]}  # fmt: skip


def extends(seen: dict[str, Any] | None, opened: dict[str, Any]) -> int:
    """The previous size, after checking *opened* extends *seen*; FeedError otherwise."""
    if seen is None:
        return 0
    old, old_root = int(seen["size"]), base64.b64decode(seen["root"])
    size, root = opened["size"], opened["root"]
    if size < old:
        raise FeedError("feed.rollback", f"{opened['origin']} went from {old} to {size} entries")
    proof = [] if size == old else _tlog_proof.consistency_proof(hashes(opened["raw"]), old, size)
    try:
        _tlog_proof.verify_consistency(old, size, old_root, root, proof)
    except _tlog.LogError as exc:
        raise FeedError("feed.fork", f"{opened['origin']}: {exc}") from exc
    return old


def entry_payload(opened: dict[str, Any], oid: str) -> dict[str, Any]:
    """The attestation payload behind one entry, whose bytes hash to *oid*; FeedError."""
    from opentine.kernel import KernelError, ObjectEnvelope

    encoded = opened["objects"].get(oid)
    if not isinstance(encoded, str) or len(encoded) > 2 * MAX_OBJECT_BYTES:
        raise FeedError("verdict.missing", f"{oid}: the snapshot does not carry its object")
    try:
        envelope = ObjectEnvelope.decode(base64.b64decode(encoded, validate=True), oid)
    except (KernelError, ValueError) as exc:
        raise FeedError("verdict.forged", f"{oid}: the object does not hash to its id") from exc
    payload = envelope.payload()
    if envelope.object_type != "attestation" or not isinstance(payload, dict):
        raise FeedError("verdict.forged", f"{oid} is not an attestation")
    return payload


__all__ = ["entry_payload", "extends", "hashes", "open_snapshot", "parse"]
