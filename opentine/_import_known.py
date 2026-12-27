"""Finding the run a session was already imported as.

An import stamps its run with the time and a fresh session id, so the same file
imported twice gives two run ids over the same steps, and a total over both
counts every step twice. Two runs are the same import when everything else in
their payloads is equal. The candidates are the ``runs/*`` refs, ``heads/main``
and the ref being written.

Comparing means reading each candidate, so ``.tine/index/imports.json`` keeps
the digest of each one seen. It is a cache like the other files in ``index``:
missing entries are read again, and a match is checked against the stored run
before it is used, so a lost or edited file costs time or a second copy.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from opentine.kernel import KernelError, canonical_json, parse_oid
from opentine.repository._paths import atomic_bytes, internal_path

#: What differs between two imports of one file.
_STAMPS = frozenset({"created_at", "finished_at", "session_id"})
MAX_INDEX_BYTES = 64 * 1024 * 1024


def _digest(repo: Any, run_id: str) -> str:
    payload = repo.get(run_id).payload()
    kept = {key: value for key, value in payload.items() if key not in _STAMPS}
    return hashlib.sha256(canonical_json(kept)).hexdigest()


def _load(path: Any) -> dict[str, str]:
    try:
        if path.stat().st_size > MAX_INDEX_BYTES:
            return {}
        found = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def known_import(repo: Any, run_id: str, ref: str | None) -> str | None:
    """The stored run that is the same import as *run_id*, or ``None``."""
    wanted = _digest(repo, run_id)
    refs = repo.list_refs()
    held = {oid for name, oid in refs.items() if name.startswith("runs/")}
    held.update(refs[name] for name in ("heads/main", ref) if name in refs)
    path = internal_path(repo.path, "index", "imports.json")
    saved = _load(path)
    index: dict[str, str] = {}
    for oid in held:
        key = parse_oid(oid)[1]
        value = saved.get(key)
        try:
            index[key] = value if isinstance(value, str) else _digest(repo, oid)
        except (KernelError, KeyError, OSError):
            continue  # fsck names an unreadable run
    index[parse_oid(run_id)[1]] = wanted
    if index != saved:
        try:
            atomic_bytes(path, canonical_json(index))
        except OSError:
            pass  # a cache
    for oid in sorted(held - {run_id}):
        if index.get(parse_oid(oid)[1]) == wanted and _digest(repo, oid) == wanted:
            return oid
    return None


__all__ = ["known_import"]
