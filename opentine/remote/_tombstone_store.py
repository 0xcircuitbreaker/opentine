"""A remote's tombstones: ``<objects root>/.tombstones/<tenant>/<blob hex>.json`` (0.46).

Beside ``.holds``, outside every tenant's object tree (no tenant name starts
with ``.``). One canonical-JSON ``opentine.tombstone`` per purged blob, stored
exactly as a client signed it: the server checks its shape, never signs one and
cannot check an HMAC signature (it never holds a user's key). A tombstoned oid
counts as a resolved link for the tenant (``TenantRepo._link_exists``), so
events that link a purged blob still install and serve; the blob itself is a
shallow boundary of every pack the server builds.

A tombstone whose sender may not purge here only says that the sender has no such
blob: it is *declared* (an empty ``<blob hex>.declared`` beside it), and gives way to a
pushed pack that holds the bytes (:func:`superseded`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from opentine._codec_io import atomic_write_bytes
from opentine._signed_record import BLOB_OID
from opentine._tombstone import well_formed
from opentine.kernel import canonical_json, parse_oid
from opentine.remote.backend import valid_tenant

MAX_BYTES = 64 * 1024


def _path(root: Path, tenant: str, oid: str) -> Path:
    if not BLOB_OID.fullmatch(oid):
        raise ValueError("a tombstone names a blob oid")
    return Path(root) / ".tombstones" / valid_tenant(tenant) / f"{parse_oid(oid)[1]}.json"


def has(root: Path, tenant: str, oid: str) -> bool:
    try:
        return _path(root, tenant, oid).is_file()
    except ValueError:
        return False


def read(root: Path, tenant: str, oid: str) -> dict[str, Any] | None:
    try:
        raw = _path(root, tenant, oid).read_bytes()
    except (FileNotFoundError, ValueError):
        return None
    if len(raw) > MAX_BYTES:
        return None
    return well_formed(json.loads(raw))


def _mark(path: Path) -> Path:
    return path.with_suffix(".declared")


def write(root: Path, tenant: str, record: dict[str, Any], *, declared: bool = False) -> bool:
    """Store *record*; ``False`` when the tenant already holds a tombstone for its oid.

    One that is not *declared* replaces one that is."""
    well_formed(record)
    path = _path(root, tenant, record["oid"])
    if path.exists() and (declared or not _mark(path).exists()):
        return False
    data = canonical_json(record)
    if len(data) > MAX_BYTES:
        raise ValueError("tombstone exceeds its size limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    if declared:  # first: a crash leaves a mark without a record, never the reverse
        atomic_write_bytes(_mark(path), b"", fsync=True, mode=0o600)
    atomic_write_bytes(path, data, fsync=True, mode=0o600)
    if not declared:
        _mark(path).unlink(missing_ok=True)
    return True


def remove(root: Path, tenant: str, oid: str) -> None:
    path = _path(root, tenant, oid)
    path.unlink(missing_ok=True)
    _mark(path).unlink(missing_ok=True)


def _root(objects: Any) -> Path | None:
    return getattr(objects, "root", None) or getattr(objects, "holds_root", None)


def purged(objects: Any, tenant: str, oid: str) -> bool:
    """Whether *oid* has a tombstone that keeps its bytes out: one that is not declared."""
    if not tombstoned(objects, tenant, oid):
        return False
    root = _root(objects)
    return root is None or not _mark(_path(root, tenant, oid)).exists()


def superseded(objects: Any, tenant: str, oids: list[str]) -> None:
    """Drop the declared tombstones of blobs the tenant now holds."""
    root = _root(objects)
    if root is None or not (Path(root) / ".tombstones" / valid_tenant(tenant)).is_dir():
        return
    for oid in oids:
        if BLOB_OID.fullmatch(oid) and _mark(_path(root, tenant, oid)).exists():
            remove(root, tenant, oid)


def tombstoned(objects: Any, tenant: str, oid: str) -> bool:
    """Whether *objects* (any ``ObjectStore``) records a tombstone for *oid*."""
    check = getattr(objects, "tombstoned", None)
    return bool(callable(check) and check(tenant, oid))


__all__ = ["has", "purged", "read", "remove", "superseded", "tombstoned", "write"]
