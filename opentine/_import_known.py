"""Finding the run a session was already imported as.

An import stamps its run with the time and a fresh session id, so the same file
imported twice gives two run ids over the same steps, and a total over both
counts every step twice. Two runs are the same import when everything else in
their payloads is equal. The candidates are the runs refs name: a session first
imported onto ``experiments/x`` or a branch is that run, not a new one.

Comparing means reading each candidate, so ``.tine/index/imports.json`` keeps
the digest of each one seen. It is a cache like the other files in ``index``:
missing entries are read again, and a match is checked against the stored run
before it is used, so a lost or edited file costs time or a second copy.

:func:`importing` makes the search and the publishing that follows one step, so two
imports of one file at the same time store one run.
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentine import _json_shallow
from opentine.kernel import KernelError, canonical_json, parse_oid
from opentine.repository._paths import atomic_bytes, internal_path

#: What differs between two imports of one file.
_STAMPS = frozenset({"created_at", "finished_at", "session_id"})
MAX_INDEX_BYTES = 64 * 1024 * 1024
LOCK_WAIT = 60.0


@contextmanager
def importing(repo: Any, wait: float = LOCK_WAIT) -> Iterator[None]:
    """Hold the repository's import lock; after *wait* seconds go on without it.

    Going on costs a second copy at worst, and failing would lose the import.
    """
    from opentine.repository import _winretry
    from opentine.repository._lockfile import acquire
    from opentine.repository._paths import durable_directory

    path = internal_path(repo.path, "index", "imports.lock")
    deadline, held = time.monotonic() + wait, False
    while not held:
        try:
            durable_directory(path.parent)
            os.close(acquire(path, 0o600))
            held = True
        except FileExistsError:
            if time.monotonic() > deadline:
                break
            time.sleep(0.01)
        except OSError:
            break
    try:
        yield
    finally:
        if held:
            _winretry.unlink(path)


def _digest(repo: Any, run_id: str) -> str:
    payload = repo.get(run_id).payload()
    kept = {key: value for key, value in payload.items() if key not in _STAMPS}
    return hashlib.sha256(canonical_json(kept)).hexdigest()


def _load(path: Any) -> dict[str, str]:
    try:
        if path.stat().st_size > MAX_INDEX_BYTES:
            return {}
        found = _json_shallow.loads_file(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def known_import(repo: Any, run_id: str) -> str | None:
    """The stored run that is the same import as *run_id*, or ``None``."""
    wanted = _digest(repo, run_id)
    held = {oid for oid in repo.list_refs().values() if oid.startswith("run:")}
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
    known = None
    for oid in sorted(held - {run_id}):
        key = parse_oid(oid)[1]
        if index.get(key) != wanted:
            continue
        try:
            if _digest(repo, oid) == wanted:
                known = oid
                break
        except (KernelError, KeyError, OSError):
            del index[key]  # lost or damaged since: this import stores it again
    if known is None:
        index[parse_oid(run_id)[1]] = wanted
    if index != saved:
        try:
            atomic_bytes(path, canonical_json(index))
        except OSError:
            pass  # a cache
    return known


__all__ = ["importing", "known_import"]
