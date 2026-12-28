"""Where a repository keeps its tombstones: ``tombstones/<blob hex>.json`` (0.46).

One file per purged blob, holding the signed ``opentine.tombstone`` record
(:mod:`opentine._tombstone`) as canonical JSON. The record is not an object: it
cannot live in the object store without an oid of its own, and the oid it
names must stay the one every event links. Packs carry objects only; a purged
blob is a shallow boundary of any pack that would have carried it, and the
tombstone travels beside the pack (``tine push`` and ``fetch`` on a remote that
lists ``caps.tombstones``, and the ``tombstones`` key of a bundle manifest).

Records written here are well formed and signed; their *trust* is a separate
question, because an imported record may be HMAC-signed under a key this
repository never holds. One that came from a bundle, a fetch or a pack is
marked by an empty ``<blob hex>.unverified`` file beside it, written first.
``fsck`` lists the marked ones and ``tine repo storage purge verify`` removes
the mark once the signature holds under a key the caller names. A marked record
is not passed on (:func:`carried`): a server that gets a tombstone drops the blob
from every later push, so a forged one would travel with an honest push. A record
received before the mark existed carries none.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opentine._signed_record import BLOB_OID
from opentine._tombstone import well_formed
from opentine.kernel import canonical_json, parse_oid
from opentine.repository._paths import atomic_bytes, internal_path

DIRECTORY = "tombstones"
MAX_TOMBSTONE_BYTES = 64 * 1024
MAX_CARRIED = 10_000


def path_for(repo: Any, oid: str) -> Path:
    if not BLOB_OID.fullmatch(oid):
        raise ValueError(f"only a blob can be purged: {oid}")
    return internal_path(repo.path, DIRECTORY, f"{parse_oid(oid)[1]}.json")


def read(repo: Any, oid: str) -> dict[str, Any] | None:
    """The stored tombstone of *oid*, or ``None``; a corrupt file raises ``ValueError``."""
    try:
        raw = path_for(repo, oid).read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return None
    if len(raw) > MAX_TOMBSTONE_BYTES:
        raise ValueError(f"tombstone of {oid} exceeds its size limit")
    record = well_formed(json.loads(raw))
    if record["oid"] != oid:
        raise ValueError(f"tombstone file of {oid} names {record['oid']}")
    return record


def listed(repo: Any) -> list[str]:
    """Every blob oid with a tombstone file, sorted."""
    directory = Path(repo.path) / DIRECTORY
    if not directory.is_dir():
        return []
    return sorted(
        f"blob:sha256:{path.stem}"
        for path in directory.glob("*.json")
        if BLOB_OID.fullmatch(f"blob:sha256:{path.stem}")
    )


def _mark(repo: Any, oid: str) -> Path:
    return path_for(repo, oid).with_suffix(".unverified")


def unverified(repo: Any) -> list[str]:
    """Blobs whose tombstone was received and not checked under a trusted key, sorted."""
    return [oid for oid in listed(repo) if _mark(repo, oid).exists()]


def accept(repo: Any, oid: str) -> None:
    """The caller verified the received tombstone of *oid* under a key it trusts."""
    _mark(repo, oid).unlink(missing_ok=True)


def write(repo: Any, record: dict[str, Any], *, received: bool = False) -> bool:
    """Store a well-formed signed *record*; ``False`` when one is already stored.

    A purge here (not *received*) replaces an unverified record from elsewhere.
    """
    well_formed(record)
    target, mark = path_for(repo, record["oid"]), _mark(repo, record["oid"])
    if target.exists() and (received or not mark.exists()):
        return False
    data = canonical_json(record)
    if len(data) > MAX_TOMBSTONE_BYTES:
        raise ValueError("tombstone exceeds its size limit")
    if received:
        atomic_bytes(mark, b"")
    atomic_bytes(target, data)
    if not received:
        mark.unlink(missing_ok=True)
    return True


def carried(repo: Any, oids: Any, *, received: bool = False) -> list[dict[str, Any]]:
    """The stored tombstones of *oids* (the shallow boundaries of a pack), sorted by oid.

    Those marked unverified are left out, unless *received*: only a copy of a whole
    tenant (``tine share tenant``) passes them on.
    """
    out = []
    for oid in sorted(set(oids)):
        record = read(repo, oid) if BLOB_OID.fullmatch(oid) else None
        if record is not None and (received or not _mark(repo, oid).exists()):
            out.append(record)
    return out


def install(repo: Any, records: Any) -> int:
    """Store received tombstones of blobs this repository does not hold; return the count.

    They are marked unverified: whoever sent the pack chose them.

    A received tombstone never deletes local bytes: purging what this
    repository holds is ``tine repo storage purge``, under a key of its own.
    """
    if not isinstance(records, list) or len(records) > MAX_CARRIED:
        raise ValueError("tombstones must be a list of at most 10000 records")
    count = 0
    for record in records:
        well_formed(record)
        if not repo.has(record["oid"]) and write(repo, record, received=True):
            count += 1
    return count


__all__ = ["DIRECTORY", "accept", "carried", "install", "listed", "path_for", "read",
           "unverified", "write"]  # fmt: skip
