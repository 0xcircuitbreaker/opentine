"""What each stored object links to, remembered at ``.tine/query/links.sqlite``.

An object never changes, so its links need reading once. The query index and the
totals over a repository's runs walk the same reachability as ``tine prune``
(:func:`._prune_roots.reachable`) on every refresh; with this cache a walk reads
only objects stored since the last one. Derived and rebuildable: a missing,
damaged or read-only cache only costs reads, and ``tine prune`` never uses it.

One row per object: its id (a kind byte and the 32-byte digest) and the ids it
links or mentions, packed the same way. A run's own events come first, in order.
``snapshots`` keeps what tells two snapshots of one recording apart
(:mod:`._live_runs`).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine.kernel import canonical_json
from opentine.repository._packs import pack_set
from opentine.repository._prune_roots import OID_BYTES, UnsafePlan, read_links

FORMAT = 2
WIDTH = 33
_KINDS = ("blob", "event", "run", "attestation", "annotation")
#: Fields of a run that change as its recorder appends (``trace._run_state``).
_MUTABLE = {"events", "finished_at", "roots", "status", "tips"}
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS links (oid BLOB PRIMARY KEY, links BLOB NOT NULL) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS snapshots (oid BLOB PRIMARY KEY, recording TEXT NOT NULL,"
    " content TEXT NOT NULL, events INTEGER NOT NULL, ended INTEGER NOT NULL,"
    " finished REAL NOT NULL) WITHOUT ROWID;"
)
#: From this many unread objects, *workers* processes share the reading.
PARALLEL_FROM = 20_000
CHUNK = 5_000

#: ``(recording, content, events, ended, finished)`` of one run object.
Snapshot = tuple[str, str, int, int, float]


def cache_path(store: Path) -> Path:
    return _safe_write.confine(Path(store) / "query" / "links.sqlite")


def pack(oid: str) -> bytes:
    kind, _, digest = oid.partition(":sha256:")
    return bytes([_KINDS.index(kind)]) + bytes.fromhex(digest)


def unpack(packed: bytes) -> Iterator[str]:
    for start in range(0, len(packed), WIDTH):
        kind = _KINDS[packed[start]]
        yield f"{kind}:sha256:{packed[start + 1 : start + WIDTH].hex()}"


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _snapshot(payload: dict[str, Any], events: int) -> Snapshot:
    """Snapshots of one recording agree on ``recording``; a fork does not.

    A stored ``Run`` is told by its id and birth time, whatever was edited between
    two saves. ``content`` covers every field but those that grow, so with it equal
    too, one snapshot shows nothing (a prompt, a model) that the other does not.
    """
    content = _digest({key: value for key, value in payload.items() if key not in _MUTABLE})
    name = payload.get("source_run_id")
    recording = _digest([name, payload.get("created_at")]) if isinstance(name, str) else content
    finished = payload.get("finished_at")
    number = finished if isinstance(finished, int | float) else 0
    return (recording, content, events,
            int(payload.get("status") in ("completed", "failed")),
            0.0 if isinstance(finished, bool) else float(number))  # fmt: skip


def facts(repo: Any, oid: str) -> tuple[bytes, Snapshot | None]:
    """The packed links of one object, and the snapshot facts of a run."""
    envelope, links = read_links(repo, oid)
    events: list[str] = []
    snapshot = None
    if envelope.object_type == "run" and isinstance(payload := envelope.payload(), dict):
        listed = payload.get("events")
        events = [e for e in listed if isinstance(e, str)] if isinstance(listed, list) else []
        snapshot = _snapshot(payload, len(events))
    ordered = [*events, *sorted(links - set(events))]
    kept = [pack(o) for o in ordered if OID_BYTES.fullmatch(o.encode("utf-8", "replace"))]
    return b"".join(kept), snapshot


def opened(repo: Any) -> Any:
    """*repo*, opened when a worker process was given its path."""
    from opentine.repository import Repo

    return Repo.open(repo) if isinstance(repo, str) else repo


def _read(repo: Any, oids: list[str]) -> list[tuple[str, bytes, Snapshot | None]]:
    """:func:`facts` of *oids*, leaving out what cannot be read (a worker's job)."""
    repo, out = opened(repo), []
    for oid in oids:
        try:
            out.append((oid, *facts(repo, oid)))
        except (KeyError, UnsafePlan):
            continue
    return out


def in_chunks(job: Any, repo: Any, oids: list[str], workers: int | None) -> Iterator[Any]:
    """``job(repo, some oids)`` for every chunk, in order; in processes when there are many."""
    pieces = [oids[i : i + CHUNK] for i in range(0, len(oids), CHUNK)]
    if workers is None:
        workers = min(os.cpu_count() or 1, 8) if len(oids) >= PARALLEL_FROM else 1
    if workers <= 1:
        yield from (job(repo, piece) for piece in pieces)
        return
    from concurrent.futures import ProcessPoolExecutor

    project = Path(repo.path).parent.as_posix()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        yield from pool.map(job, [project] * len(pieces), pieces)


@dataclass
class LinkCache:
    """The links of every object in *stored*, read or remembered."""

    repo: Any
    stored: set[str]
    links: dict[bytes, bytes] = field(default_factory=dict)
    snapshots: dict[bytes, Snapshot] = field(default_factory=dict)

    def of(self, oid: str) -> Iterable[str]:
        """What *oid* links to; ``KeyError`` when it is not stored.

        An unreadable object links to nothing here: nothing is deleted on this
        answer, and one damaged blob must not end every query.
        """
        if oid not in self.stored:
            raise KeyError(oid)
        return unpack(self.links.get(pack(oid), b""))

    def events(self, run: str) -> bytes:
        """The packed ids of *run*'s events, in order."""
        key = pack(run)
        snapshot = self.snapshots.get(key)
        return self.links.get(key, b"")[: WIDTH * snapshot[2]] if snapshot else b""

    def _load(self, path: Path) -> None:
        if not path.is_file():
            return
        uri = f"{path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
            if db.execute("PRAGMA user_version").fetchone() != (FORMAT,):
                return
            self.links = dict(db.execute("SELECT oid, links FROM links"))
            rows = db.execute("SELECT * FROM snapshots")
            self.snapshots = {row[0]: tuple(row[1:]) for row in rows}

    def _save(self, path: Path, fresh: list[str], gone: list[bytes]) -> None:
        _safe_write.make_dir(path.parent)
        with closing(_safe_write.connect(path, timeout=10)) as db, db:
            if db.execute("PRAGMA user_version").fetchone() != (FORMAT,):
                db.executescript(
                    "DROP TABLE IF EXISTS links; DROP TABLE IF EXISTS snapshots;"
                    f"{_SCHEMA}PRAGMA user_version = {FORMAT};"
                )
            keys = [pack(oid) for oid in fresh]
            db.executemany(
                "INSERT OR REPLACE INTO links VALUES (?, ?)", ((k, self.links[k]) for k in keys)
            )
            db.executemany(
                "INSERT OR REPLACE INTO snapshots VALUES (?, ?, ?, ?, ?, ?)",
                ((k, *self.snapshots[k]) for k in keys if k in self.snapshots),
            )
            for table in ("links", "snapshots"):
                db.executemany(f"DELETE FROM {table} WHERE oid = ?", ((k,) for k in gone))


def read_order(repo: Any, oids: Iterable[str]) -> list[str]:
    """*oids* by their place in the packs, so a pass inflates each block once; then the loose."""
    chosen = list(oids)
    packed = pack_set(repo.path).in_block_order(chosen)
    return [*packed, *sorted(set(chosen).difference(packed))]


def load(repo: Any, *, workers: int | None = 1, fresh: bool = False) -> LinkCache:
    """The cache brought up to date; *fresh* reads every object again."""
    path = cache_path(repo.path)
    cache = LinkCache(repo, set(repo.iter_oids()))
    if not fresh:
        try:
            cache._load(path)
        except (sqlite3.Error, OSError):
            cache.links, cache.snapshots = {}, {}
    wanted = {pack(oid): oid for oid in cache.stored}
    gone = [key for key in cache.links if key not in wanted]
    unread = read_order(repo, (oid for key, oid in wanted.items() if key not in cache.links))
    if fresh:
        _discard(path)
    for rows in in_chunks(_read, repo, unread, workers):
        for oid, links, snapshot in rows:
            key = pack(oid)
            cache.links[key] = links
            if snapshot:
                cache.snapshots[key] = snapshot
        _store(cache, path, [oid for oid, _, _ in rows], [])  # a stopped pass keeps its work
    if gone:
        _store(cache, path, [], gone)
    return cache


def _store(cache: LinkCache, path: Path, read: list[str], gone: list[bytes]) -> None:
    try:
        cache._save(path, read, gone)
    except (sqlite3.OperationalError, OSError):
        pass  # locked or read-only: the links are read again next time
    except sqlite3.DatabaseError:
        _discard(path)


def _discard(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


__all__ = ["LinkCache", "PARALLEL_FROM", "cache_path", "facts", "in_chunks", "load", "opened",
           "pack", "read_order", "unpack"]  # fmt: skip
