"""Where each tenant's entries are in the server's transparency log (:mod:`._audit_tlog`).

Listing a tenant's entries or finding the one to prove used to read, hash and parse every
entry of every tenant, for each request. ``<db>.tlog-index`` is a SQLite file beside the
log that remembers, per entry, its tenant and leaf hash, and the newest entry of each
``(tenant, name, new)``. A request first adds the entries appended since (all of them, the
first time), checking them against the signed checkpoint: the running Merkle root over
every leaf must equal the signed one. An entry is served only if it still has the leaf
hash recorded then.

The file is derived: when it is missing, damaged, or not of this log, it is built again.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from opentine.repository import _tlog, _tlog_note
from opentine.repository._tlog import TILE_WIDTH, LogError, leaf_hash, read_bundle

_SCHEMA = """
CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), vkey TEXT NOT NULL,
  size INTEGER NOT NULL, edge BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS entries (tenant TEXT, idx INTEGER, leaf BLOB NOT NULL,
  PRIMARY KEY (tenant, idx)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS latest (key BLOB PRIMARY KEY, idx INTEGER NOT NULL) WITHOUT ROWID;
"""
_BATCH = 16_384  # rows held before they are written


def _key(tenant: Any, name: Any, new: Any) -> bytes:
    return hashlib.sha256(json.dumps([tenant, name, new]).encode()).digest()


def _extend(edge: list[bytes], size: int, leaf: bytes) -> None:
    """Add a leaf to *edge*, the roots of the full subtrees of a *size*-leaf tree."""
    while size & 1:
        leaf = _tlog._node(edge.pop(), leaf)
        size >>= 1
    edge.append(leaf)


def _root(edge: list[bytes]) -> bytes:
    if not edge:
        return _tlog.merkle_root([])
    value = edge[-1]
    for left in reversed(edge[:-1]):
        value = _tlog._node(left, value)
    return value


class LogIndex:
    """The index of the log at *root*, brought up to its current checkpoint."""

    def __init__(self, root: Path, db: sqlite3.Connection, size: int):
        self.root, self.db, self.size = root, db, size

    def newest(self, tenant: str, name: str | None, new: str | None) -> int | None:
        """The last accepted entry of *tenant* that moved *name* to *new*."""
        row = self.db.execute("SELECT idx FROM latest WHERE key = ?", (_key(tenant, name, new),))
        found = row.fetchone()
        return None if found is None else found[0]

    def page(self, tenant: str, after: int, limit: int) -> list[tuple[int, bytes]]:
        """At most *limit* entries of *tenant* past index *after*, as ``(index, bytes)``."""
        rows = self.db.execute(
            "SELECT idx, leaf FROM entries WHERE tenant = ? AND idx > ? ORDER BY idx LIMIT ?",
            (tenant, after, limit),
        ).fetchall()
        bundles: dict[int, list[bytes]] = {}
        out = []
        for index, leaf in rows:
            number, place = divmod(index, TILE_WIDTH)
            if number not in bundles:
                bundles = {number: read_bundle(self.root, self.size, number)}
            entry = bundles[number][place]
            if leaf_hash(entry) != leaf:
                raise LogError(f"log entry {index} changed after it was checked")
            out.append((index, entry))
        return out


def _rows(root: Path, size: int, first: int, edge: list[bytes]) -> Iterator[tuple[int, bytes, Any]]:
    """``(index, leaf, entry)`` from *first* on, adding each leaf to *edge*."""
    for number in range(first // TILE_WIDTH, -(-size // TILE_WIDTH)):
        for place, raw in enumerate(read_bundle(root, size, number)):
            index = number * TILE_WIDTH + place
            if index < first:
                continue
            leaf = leaf_hash(raw)
            _extend(edge, index, leaf)
            yield index, leaf, json.loads(raw)


def _catch_up(root: Path, db: sqlite3.Connection) -> int:
    """Index the entries the signed checkpoint has beyond the last one; its size."""
    vkey = _tlog_note.stored_vkey(root)
    _, size, signed = _tlog_note.open_checkpoint((root / "checkpoint").read_bytes(), vkey)
    if size > _tlog.MAX_LOG_ENTRIES:
        raise LogError("log size is out of range")
    row = db.execute("SELECT vkey, size, edge FROM state").fetchone()
    if row is not None and row[0] == vkey and row[1] <= size:
        edge = _add(root, db, size, row[1], row[2])
        if _root(edge) == signed:
            if row[1] != size:
                _save_state(db, vkey, size, edge)
            return size
    db.execute("DELETE FROM entries")  # no index yet, or one of another log
    db.execute("DELETE FROM latest")
    edge = _add(root, db, size, 0, b"")
    if _root(edge) != signed:
        raise LogError("log entries do not match the signed checkpoint root")
    _save_state(db, vkey, size, edge)
    return size


def _save_state(db: sqlite3.Connection, vkey: str, size: int, edge: list[bytes]) -> None:
    row = (vkey, size, b"".join(edge))
    db.execute("INSERT OR REPLACE INTO state VALUES (1, ?, ?, ?)", row)


def _add(root: Path, db: sqlite3.Connection, size: int, done: int, packed: bytes) -> list[bytes]:
    """Add the rows of entries *done* to *size*; the edge of the tree they all make."""
    edge = [packed[at : at + 32] for at in range(0, len(packed), 32)]
    places: list[tuple[str, int, bytes]] = []
    newest: list[tuple[bytes, int]] = []
    for index, leaf, entry in _rows(root, size, done, edge):
        places.append((entry["tenant"], index, leaf))
        if entry.get("outcome") in ("ok", "forced"):
            newest.append((_key(entry["tenant"], entry.get("name"), entry.get("new")), index))
        if len(places) >= _BATCH:
            _store(db, places, newest)
    _store(db, places, newest)
    return edge


def _store(db: sqlite3.Connection, places: list, newest: list) -> None:
    db.executemany("INSERT OR REPLACE INTO entries VALUES (?, ?, ?)", places)
    db.executemany("INSERT OR REPLACE INTO latest VALUES (?, ?)", newest)
    places.clear()
    newest.clear()


@contextmanager
def opened(root: Path) -> Iterator[LogIndex]:
    """The up-to-date index of the log at *root*; ``LogError`` when the log is not sound."""
    path = root.with_name(root.name + "-index")
    try:
        db, size = _current(root, path)
    except sqlite3.OperationalError:  # locked or unreadable: not damage
        raise
    except sqlite3.DatabaseError:
        path.unlink(missing_ok=True)
        db, size = _current(root, path)
    try:
        yield LogIndex(root, db, size)
    finally:
        db.close()


def _current(root: Path, path: Path) -> tuple[sqlite3.Connection, int]:
    db = sqlite3.connect(path, timeout=30, isolation_level=None)
    try:
        db.executescript(_SCHEMA)
        # The checkpoint is read inside the write lock: no request can see an older one
        # than the index already holds.
        db.execute("BEGIN IMMEDIATE")
        size = _catch_up(root, db)
        db.execute("COMMIT")
    except BaseException:
        db.close()  # an open transaction rolls back
        raise
    return db, size


__all__ = ["LogIndex", "opened"]
