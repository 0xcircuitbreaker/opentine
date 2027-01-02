"""Code search over a tenant's mirror (0.55): the ``repo-search --hybrid`` ranking, per tenant.

The cache is ``<mirror>/search.sqlite3``, inside the tenant's mirror
directory, so one tenant's index can never answer another's query and
unlinking deletes it with the mirror. It holds the text files of the default
branch head (at most :data:`MAX_FILES`, each at most :data:`MAX_FILE_BYTES`, and
:data:`MAX_TEXT_BYTES` of text in all, which files with the same content share):
an FTS5 table ranked by BM25 (when SQLite has FTS5) and ``hash-ngram/1``
vectors (:class:`opentine.repository._embed.HashEmbedder`, deterministic and
local), fused by reciprocal rank fusion exactly as ``repo-search --hybrid``
fuses runs (:func:`opentine.repository._hybrid.fuse`). The index is derived,
counts towards the mirror's size limit and is rebuilt when a sync finds a new
head; it is never authoritative.
"""

from __future__ import annotations

import logging
import math
import sqlite3
import struct
from contextlib import closing
from pathlib import Path
from typing import Any

from opentine import _mirror_git as gitio
from opentine.remote import _mirror_store as store
from opentine.remote._mirror_walk import Walk
from opentine.repository._embed import HashEmbedder
from opentine.repository._hybrid import fuse
from opentine.repository._search_index import fts5_available
from opentine.repository._search_query import _WORD, fts_query

LOG = logging.getLogger("opentine.mirror")
MAX_FILES = 5000
MAX_FILE_BYTES = 256 * 1024
MAX_TEXT_BYTES = 64 * 1024 * 1024
MAX_HITS = 50
_EMBED_CHARS = 8192
#: 2: a file's text is held once for all its paths (``names``), and FTS5 does not copy it.
_FORMAT = "2"
_SCHEMA = """
CREATE TABLE files (path TEXT, body TEXT, vec BLOB);
CREATE TABLE names (path TEXT PRIMARY KEY, file INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX names_by_file ON names (file, path);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _path(root: Path, tenant: str) -> Path:
    return store.directory(root, tenant) / "search.sqlite3"


def _indexed(target: Path) -> str | None:
    """The commit a complete index of this format holds."""
    try:
        with closing(sqlite3.connect(f"{target.absolute().as_uri()}?mode=ro", uri=True)) as db:
            meta = dict(db.execute("SELECT key, value FROM meta"))
    except sqlite3.Error:
        return None
    return meta.get("commit") if meta.get("format") == _FORMAT else None


def rebuild(root: Path, tenant: str, branch: str, max_text: int = MAX_TEXT_BYTES) -> int:
    """Index the default branch head unless it is indexed; the number of paths added."""
    target = _path(root, tenant)
    repo = store.repo(root, tenant)
    try:
        commit = gitio.resolve(repo, branch)
    except gitio.Missing:
        target.unlink(missing_ok=True)
        return 0
    if _indexed(target) == commit:
        return 0
    target.unlink(missing_ok=True)
    found = Walk(repo, commit, max_files=MAX_FILES, max_file=MAX_FILE_BYTES,
                 max_text=min(max_text, MAX_TEXT_BYTES))  # fmt: skip
    with closing(sqlite3.connect(target)) as db, db:
        db.executescript(_SCHEMA)
        numbers: dict[str, int] = {}
        names: dict[int, list[str]] = {}
        for oid, path, text in found.files():
            if text is not None:
                numbers[oid] = len(numbers) + 1
                [vector] = HashEmbedder().embed([text[:_EMBED_CHARS]])
                db.execute("INSERT INTO files (rowid, body, vec) VALUES (?, ?, ?)",
                           (numbers[oid], text,
                            struct.pack(f"<{len(vector)}f", *vector)))  # fmt: skip
            names.setdefault(numbers[oid], []).append(path)
            db.execute("INSERT INTO names VALUES (?, ?)", (path, numbers[oid]))
        db.executemany("UPDATE files SET path = ? WHERE rowid = ?",
                       (("\n".join(paths), number) for number, paths in names.items()))  # fmt: skip
        if fts5_available():
            db.execute("CREATE VIRTUAL TABLE fts USING fts5(path, body, content='files')")
            db.execute("INSERT INTO fts(fts) VALUES ('rebuild')")
        db.execute("INSERT INTO meta VALUES ('commit', ?)", (commit,))
        if not found.late:  # else the next sync tries again
            db.execute("INSERT INTO meta VALUES ('format', ?)", (_FORMAT,))
        return int(db.execute("SELECT COUNT(*) FROM names").fetchone()[0])


def refresh(root: Path, tenant: str, branch: str, max_bytes: int) -> None:
    """:func:`rebuild` for a sync, within what *max_bytes* leaves beside the git folder.

    A repository that cannot be indexed has no search index; its sync still counts.
    """
    target = _path(root, tenant)
    try:
        room = max_bytes - gitio.size(store.repo(root, tenant))
        rebuild(root, tenant, branch, max(0, room) // 2)  # the text, and as much for FTS5
        if target.is_file() and target.stat().st_size > max(0, room):
            target.unlink()
    except Exception:  # noqa: BLE001 - whatever the upstream holds, the mirror stays usable
        LOG.warning("no code search for %s: indexing failed", tenant, exc_info=True)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass


def _line(text: str, words: list[str]) -> tuple[int, str]:
    folded = [w.casefold() for w in words]
    for number, line in enumerate(text.splitlines(), 1):
        if any(word in line.casefold() for word in folded):
            return number, line.strip()[:200]
    return 1, (text.splitlines() or [""])[0].strip()[:200]


def _names(db: sqlite3.Connection, file: int, folded: list[str], limit: int) -> list[str]:
    """Paths of one file's text, those the query names first."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'names'").fetchone():
        query = "SELECT path FROM files WHERE rowid = ?"  # before format 2: one row per path
    else:
        query = "SELECT path FROM names WHERE file = ? ORDER BY path"
    paths = [row[0] for row in db.execute(query, (file,))]
    return sorted(paths, key=lambda p: not any(w in p.casefold() for w in folded))[:limit]


def _lexical(db: sqlite3.Connection, query: str, folded: list[str]) -> list[int]:
    fts = db.execute("SELECT 1 FROM sqlite_master WHERE name = 'fts'").fetchone()
    if fts5_available() and fts:
        rows = db.execute("SELECT rowid FROM fts WHERE fts MATCH ? ORDER BY bm25(fts) LIMIT 200",
                          (fts_query(query),))  # fmt: skip
        return [row[0] for row in rows]
    rows = db.execute("SELECT rowid, path, body FROM files ORDER BY path")
    return [number for number, path, body in rows
            if all(w in body.casefold() or w in path.casefold() for w in folded)]  # fmt: skip


def search(root: Path, tenant: str, query: str, limit: int = MAX_HITS) -> dict[str, Any]:
    """``{commit, hits: [{path, line, snippet}]}`` best first; no index is no hits."""
    words = _WORD.findall(query)
    path = _path(root, tenant)
    if not words or not path.is_file():
        return {"commit": None, "hits": []}
    limit = max(1, min(limit, MAX_HITS))
    folded = [w.casefold() for w in words]
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        commit = db.execute("SELECT value FROM meta WHERE key = 'commit'").fetchone()[0]
        lexical = _lexical(db, query, folded)
        probe = HashEmbedder().embed([query])[0]
        scored = []
        for number, name, vec in db.execute("SELECT rowid, path, vec FROM files"):
            values = struct.unpack(f"<{len(vec) // 4}f", vec)
            score = sum(a * b for a, b in zip(probe, values, strict=False))
            if score > 0 and not math.isnan(score):
                scored.append((-score, name[: gitio.MAX_PATH], number))
        semantic = [number for *_, number in sorted(scored)[:200]]
        # ids as text, which fuse() ranks: a path can be many, and a file has one id
        order = [
            int(n) for n in fuse([f"{n:09d}" for n in lexical], [f"{n:09d}" for n in semantic])
        ]
        named = set(lexical)
        hits: list[dict[str, Any]] = []
        for number in (n for n in order if n in named or not lexical):
            if len(hits) >= limit:
                break
            body = db.execute("SELECT body FROM files WHERE rowid = ?", (number,)).fetchone()[0]
            line, snippet = _line(body, words)
            for name in _names(db, number, folded, limit - len(hits)):
                hits.append({"path": name, "line": line, "snippet": snippet})
    return {"commit": commit, "hits": hits}


__all__ = ["MAX_FILES", "MAX_HITS", "rebuild", "refresh", "search"]
