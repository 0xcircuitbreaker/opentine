"""The verified-results feed, publisher side (0.99): ``tine feed publish|cosign|show``.

A feed is an ``opentine-log/1`` tile log in ``.tine/feed/`` whose entries are
the ids of existing, Ed25519-signed attestations (one ``attestation:sha256:``
id per entry, ASCII), and whose signed checkpoint is the log's ordinary
signed note. Nothing here is a new object kind or wire format: the log is the
existing transparency log, the entries are existing attestations, and the
snapshot (:func:`snapshot`) a subscriber reads is the ``tine feed show --json``
output, published as a schema.

* the origin is ``opentine.feed/<16 hex>``, random per repository, so two
  feeds never share a witness state; the log key is generated on first use;
* an entry is admitted only when its attestation verifies, its ``signer`` is
  the key that signed it (``used_key_fingerprint``) and it is not already in
  the feed; every entry is held (``feed:<origin>``) so a prune cannot delete
  what the feed serves;
* witness cosignatures (``tine trust witness feed``) are merged by :func:`cosign`
  into ``cosigned``, only when their checkpoint body is the current one;
* a feed is private: ``listed`` (opt-in, ``--list``) only marks it for a hub
  index; serving it at all is the operator's choice (``tine serve``).
"""

from __future__ import annotations

import base64
import secrets
from pathlib import Path
from typing import Any

from opentine.repository import _tlog_cosign, _tlog_note
from opentine.repository._paths import atomic_bytes, durable_directory

FOLDER = "feed"
ORIGIN_PREFIX = "opentine.feed/"
SNAPSHOT = "tine-cli-feed/1"
MAX_ENTRIES = 4096
HOLD = "feed:"  # opentine.repository._holds.FEED: never released


class FeedError(ValueError):
    """A refusal with a command-level ``feed.*`` code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def root(repo: Any) -> Path:
    return Path(repo.path) / FOLDER


def origin(repo: Any) -> str:
    marker = root(repo) / "origin"
    try:
        return marker.read_bytes().decode("ascii").strip()
    except FileNotFoundError:
        durable_directory(marker.parent)
        atomic_bytes(marker, (ORIGIN_PREFIX + secrets.token_hex(8) + "\n").encode("ascii"))
        return marker.read_bytes().decode("ascii").strip()


def entries(repo: Any) -> list[str]:
    folder = root(repo)
    if not (folder / "checkpoint").exists():
        return []
    raw = _tlog_note.verify_log(folder, origin(repo))
    return [e.decode("ascii") for e in raw]


def check_attestation(repo: Any, oid: str) -> dict[str, Any]:
    """The payload of a signed attestation whose signer is its signing key, or FeedError."""
    from opentine._signing_pins import used_key_fingerprint
    from opentine.attest_signing import verify_attestation

    if not (isinstance(oid, str) and oid.startswith("attestation:sha256:")):
        raise FeedError("feed.not-attestation", f"not an attestation id: {oid}")
    try:
        payload = repo.get(oid).payload()
    except Exception as exc:  # noqa: BLE001 - a missing or unreadable object is refused
        raise FeedError("feed.not-found", f"{oid} cannot be read here") from exc
    result = verify_attestation(payload, trust_embedded=True)
    if not result.ok or result.algorithm != "ed25519":
        raise FeedError("feed.unsigned", f"{oid} is not a verifying Ed25519 attestation")
    if used_key_fingerprint(payload.get("signature")) != payload.get("signer"):
        raise FeedError("feed.signer-unbound", f"{oid}: the signer is not the key that signed")
    return payload


def publish(repo: Any, oids: list[str], *, listed: bool | None = None) -> dict[str, Any]:
    """Append each attestation id (checked, held, de-duplicated) and sign a checkpoint."""
    from opentine.repository._holds import hold_row

    have = entries(repo)
    seen = set(have)
    for oid in oids:
        check_attestation(repo, oid)
        if oid in seen:
            raise FeedError("feed.duplicate", f"{oid} is already in the feed")
        seen.add(oid)
    if len(seen) > MAX_ENTRIES:
        raise FeedError("feed.full", f"a feed holds at most {MAX_ENTRIES} entries")
    name, folder = origin(repo), root(repo)
    for oid in oids:
        hold_row(repo, oid, HOLD + name)
        _tlog_note.append(folder, name, lambda _tail, oid=oid: oid.encode("ascii"))
    if listed is not None:
        atomic_bytes(folder / "listed", b"1\n" if listed else b"0\n")
    return {"origin": name, "added": list(oids), "size": len(have) + len(oids)}


def is_listed(repo: Any) -> bool:
    try:
        return (root(repo) / "listed").read_bytes().strip() == b"1"
    except FileNotFoundError:
        return False  # private by default


def checkpoint(repo: Any) -> bytes:
    """The current checkpoint with every merged cosignature that is still for it."""
    folder = root(repo)
    try:
        note = (folder / "checkpoint").read_bytes()
    except FileNotFoundError as exc:
        raise FeedError("feed.empty", "nothing has been published to this feed") from exc
    try:
        cosigned = (folder / "cosigned").read_bytes()
    except FileNotFoundError:
        return note
    return cosigned if _body(cosigned) == _body(note) else note


def _body(note: bytes) -> str:
    return _tlog_cosign.split_note(note)[0]


def cosign(repo: Any, notes: list[bytes]) -> dict[str, Any]:
    """Merge the cosignature lines of witnessed copies of the current checkpoint."""
    current = checkpoint(repo)
    body, lines = _tlog_cosign.split_note(current)
    merged, stale = list(lines), 0
    for note in notes:
        other_body, other_lines = _tlog_cosign.split_note(note)
        if other_body != body:
            stale += 1
            continue
        merged += [line for line in other_lines if line not in merged]
    if len(merged) > _tlog_cosign.MAX_SIGNATURE_LINES:
        raise FeedError("feed.too-many-signatures", "too many signature lines to merge")
    out = (body + "\n" + "".join(line + "\n" for line in merged)).encode("utf-8")
    atomic_bytes(root(repo) / "cosigned", out)
    return {"origin": origin(repo), "signatures": len(merged), "stale": stale}


def snapshot(repo: Any) -> dict[str, Any]:
    """What a subscriber reads: the checkpoint, the vkey, the entries and their objects."""
    have = entries(repo)
    if not have:
        raise FeedError("feed.empty", "nothing has been published to this feed")
    objects = {oid: base64.b64encode(repo.raw(oid)).decode("ascii") for oid in have}
    return {"command": "feed show", "schema": SNAPSHOT, "origin": origin(repo),
            "vkey": _tlog_note.stored_vkey(root(repo)), "listed": is_listed(repo),
            "checkpoint": checkpoint(repo).decode("utf-8"), "entries": have,
            "objects": objects}  # fmt: skip


__all__ = ["FOLDER", "FeedError", "HOLD", "MAX_ENTRIES", "SNAPSHOT", "check_attestation",
           "checkpoint", "cosign", "entries", "is_listed", "origin", "publish", "root",
           "snapshot"]  # fmt: skip
