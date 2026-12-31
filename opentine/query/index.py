"""The derived query index at ``.tine/query/index.sqlite`` (0.65).

Derived, rebuildable and never authoritative: every row is read from a
repository object, a lineage record or an eval verdict line and carries its
``oid`` (:mod:`opentine.query.rows`); deleting the file loses nothing and
``tine query index --rebuild`` writes it again. A build is staged next to the
index and moved into place, so a reader never sees half an index.

``meta`` holds ``authority`` (always ``non-authoritative``) and what the index
was built from: ``fingerprint`` (a cheap stat of the object store: the
modification times of its object folders, the names and sizes of its packs and
the folders that hold refs, logs and records), ``objects`` (sha256 of the sorted
object ids), ``roots`` (a digest of what keeps objects live), ``clusters``
(``pending`` until a statement needs ``transcript_clusters``), ``lineage`` (a digest of the
lineage folder), ``evals`` (the eval folders read and a digest of their
verdict files), ``experiments`` (the same for experiment files, 0.67) and
``elicit`` (a digest of ``.tine/elicit/links``, 0.68). The index is stale
when the lineage, eval, experiment or elicitation digest differs, or
when the fingerprint differs *and* the object ids or the roots do (a repack
moves objects without changing them).

``indexed`` names every object whose rows the index holds, so an update reads
only the others (:mod:`opentine.query.build`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
from collections.abc import Callable, Iterable
from contextlib import closing
from pathlib import Path
from typing import Any

from opentine import _safe_write
from opentine.query.rows import COLUMNS
from opentine.repository._prune_roots import git_state, roots_stat

#: /2: only runs that count, one row per step in ``unique_steps``,
#: cache token columns. /3: ``eval_results``.
#: An index in another format is rebuilt by the next query.
FORMAT = "opentine-query-index/3"
AUTHORITY = "non-authoritative"
_INDEXES = (
    "CREATE INDEX steps_oid ON steps (oid)", "CREATE INDEX steps_model ON steps (model)",
    "CREATE INDEX runs_created ON runs (created_at)",
    "CREATE INDEX verdicts_session ON monitor_verdicts (session)",
    "CREATE INDEX decisions_item ON oversight_decisions (item)",
    "CREATE INDEX evals_eval ON evals (eval)", "CREATE INDEX evals_oid ON evals (oid)",
    "CREATE INDEX eval_results_target ON eval_results (target)",
    "CREATE INDEX edges_parent ON lineage_edges (parent)",
    "CREATE INDEX results_oid ON experiment_results (oid)",
    "CREATE INDEX reproductions_manifest ON reproductions (manifest)",
    "CREATE INDEX sabotage_task ON sabotage_tasks (task)",
    "CREATE INDEX elicit_items_oid ON elicit_items (oid)",
    "CREATE INDEX custody_artifact ON weight_custody (artifact)",
    "CREATE INDEX interp_checkpoint ON interp_artifacts (checkpoint)",
    "CREATE INDEX flag_runs_run ON transcript_flag_runs (run)",
    "CREATE INDEX uplift_records_suite ON uplift_records (suite)",
    "CREATE INDEX trend_points_generation ON trend_points (generation)",
    "CREATE INDEX dataset_members_run ON dataset_members (run)",
    "CREATE INDEX ingest_batches_stream ON ingest_batches (stream, seq)",
    "CREATE INDEX ingest_audits_segment ON ingest_audits (segment)",
    "CREATE INDEX artifact_provenance_digest ON artifact_provenance (digest)",
)  # fmt: skip
_KEYS = {"runs": "PRIMARY KEY (oid)", "superseded_runs": "PRIMARY KEY (oid)",
         "steps": "PRIMARY KEY (run, seq)",
         "monitor_verdicts": "PRIMARY KEY (oid)", "oversight_decisions": "PRIMARY KEY (oid)",
         "lineage_variants": "PRIMARY KEY (variant)", "experiments": "PRIMARY KEY (oid)",
         "experiment_results": "PRIMARY KEY (oid, id)",
         "reproductions": "PRIMARY KEY (oid)", "sabotage_tasks": "PRIMARY KEY (oid)",
         "elicit_links": "PRIMARY KEY (oid)", "elicit_items": "PRIMARY KEY (oid, id)",
         "history_merges": "PRIMARY KEY (oid)", "sandbox_policies": "PRIMARY KEY (oid)",
         "containment_findings": "PRIMARY KEY (oid)",
         "budget_ledger": "PRIMARY KEY (oid)", "weight_custody": "PRIMARY KEY (oid)",
         "organism_records": "PRIMARY KEY (oid)", "transcript_flags": "PRIMARY KEY (oid)",
         "transcript_flag_runs": "PRIMARY KEY (oid, run)",
         "transcript_clusters": "PRIMARY KEY (oid)", "uplift_suites": "PRIMARY KEY (oid)",
         "uplift_records": "PRIMARY KEY (oid)", "trend_points": "PRIMARY KEY (oid)",
         "dataset_versions": "PRIMARY KEY (oid)",
         "dataset_members": "PRIMARY KEY (oid, run)",
         "dataset_tombstones": "PRIMARY KEY (oid)",
         "policy_admissions": "PRIMARY KEY (oid)", "ingest_policies": "PRIMARY KEY (oid)",
         "ingest_batches": "PRIMARY KEY (oid)", "interp_artifacts": "PRIMARY KEY (oid)",
         "probe_calibrations": "PRIMARY KEY (oid)", "ingest_segments": "PRIMARY KEY (oid)",
         "ingest_audits": "PRIMARY KEY (oid)", "eval_results": "PRIMARY KEY (oid)",
         "artifact_provenance": "PRIMARY KEY (oid)"}  # fmt: skip
VIEWS = (
    "CREATE VIEW costs AS SELECT oid, run, model, provider, cost, input_tokens, output_tokens"
    " FROM steps",
    # One row per step however many runs share it (forks); ``runs`` says how many do.
    "CREATE VIEW unique_steps AS SELECT oid, kind, model, provider, cost, duration, time_unix,"
    " input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, error,"
    " COUNT(*) AS runs FROM steps GROUP BY oid",
)


def index_path(store: Path) -> Path:
    return _safe_write.confine(Path(store) / "query" / "index.sqlite")


def _schema() -> str:
    tables = []
    for name, columns in COLUMNS.items():
        key = f", {_KEYS[name]}" if name in _KEYS else ""
        tables.append(f"CREATE TABLE {name} ({', '.join(columns)}{key});")
    tables.append("CREATE TABLE indexed (oid TEXT PRIMARY KEY) WITHOUT ROWID;")
    tables.append("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
    return "\n".join(tables)


def fingerprint(store: Path) -> str:
    """A digest of stat data only: cheap enough to check before every query."""
    lines = []
    objects = Path(store) / "objects"
    for kind in sorted(objects.iterdir()) if objects.is_dir() else []:
        if kind.is_dir():
            lines.append(f"{kind.name} {kind.stat().st_mtime_ns}")
            lines += [f"{kind.name}/{fan.name} {fan.stat().st_mtime_ns}"
                      for fan in sorted(kind.iterdir()) if fan.is_dir()]  # fmt: skip
    packs = Path(store) / "packs"
    for pack in sorted(packs.iterdir()) if packs.is_dir() else []:
        lines.append(f"packs/{pack.name} {pack.stat().st_size}")
    lines += [*roots_stat(Path(store)), git_state(Path(store).parent)]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def objects_digest(oids: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(oids)).encode("utf-8")).hexdigest()


def files_digest(files: dict[str, bytes]) -> str:
    lines = [f"{p} {hashlib.sha256(raw).hexdigest()}" for p, raw in sorted(files.items())]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def write(path: Path, chunks: Iterable[dict[str, Iterable[dict[str, Any] | tuple]]],
          meta: dict[str, str], *, keep: Callable[[sqlite3.Connection], None] | None = None,
          indexed: Iterable[str] = ()) -> dict[str, int]:  # fmt: skip
    """Write the index at *path* (staged, then moved into place). Row counts per table.

    *chunks* yields ``{table: rows}`` pieces, so a large build streams. With *keep*
    the rows start from a copy of the index at *path*, after ``keep(db)`` has
    deleted those that no longer hold. *indexed* are the objects added.
    """
    _safe_write.make_dir(path.parent)
    staged = path.with_name(f"{path.name}.{os.getpid()}.staged")
    for stale in (staged, Path(f"{staged}-journal")):
        stale.unlink(missing_ok=True)
    if keep:
        shutil.copyfile(path, staged)
    with closing(_safe_write.connect(staged)) as db:
        db.executescript("PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;")
        if keep:
            keep(db)
        else:
            db.executescript(_schema())
        for chunk in chunks:
            for name, rows in chunk.items():
                _insert(db, name, rows)
        db.executemany("INSERT OR IGNORE INTO indexed VALUES (?)", ((oid,) for oid in indexed))
        for statement in () if keep else (*_INDEXES, *VIEWS):
            db.execute(statement)
        counts = _set_counts(db)
        full = {"format": FORMAT, "authority": AUTHORITY, **meta}
        db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", sorted(full.items()))
        db.commit()
    os.replace(staged, path)
    return counts


def _set_counts(db: sqlite3.Connection) -> dict[str, int]:
    counts = {name: db.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0] for name in COLUMNS}
    db.execute("INSERT OR REPLACE INTO meta VALUES ('counts', ?)",
               (json.dumps(counts, sort_keys=True),))  # fmt: skip
    return counts


def drop(db: sqlite3.Connection, tables: Iterable[str], gone: Iterable[str]) -> None:
    """Empty *tables*, and delete every row the objects *gone* contributed to the others."""
    tables = set(tables)
    db.execute("CREATE TEMP TABLE gone (oid TEXT PRIMARY KEY)")
    db.executemany("INSERT INTO gone VALUES (?)", ((oid,) for oid in gone))
    for name in COLUMNS:
        column = "run" if name == "steps" else "oid"
        where = "" if name in tables else f" WHERE {column} IN (SELECT oid FROM gone)"
        db.execute(f"DELETE FROM {name}{where}")
    db.execute("DELETE FROM indexed WHERE oid IN (SELECT oid FROM gone)")


def fill(path: Path, name: str, rows: Iterable[dict[str, Any]], key: str, value: str,
         *, read_from: dict[str, str]) -> None:  # fmt: skip
    """Replace one table's rows in place and set the ``meta`` *key* that says so.

    Nothing is written when the index at *path* is no longer the one whose ``meta``
    was *read_from*: another process may have replaced it since.
    """
    with closing(_safe_write.connect(path, timeout=10)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        now = dict(db.execute("SELECT key, value FROM meta"))
        if any(now.get(k) != read_from.get(k) for k in ("format", "objects", "roots")):
            return
        db.execute(f"DELETE FROM {name}")
        _insert(db, name, rows)
        _set_counts(db)
        db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))


def _insert(db: sqlite3.Connection, name: str, rows: Iterable[dict[str, Any] | tuple]) -> None:
    columns = COLUMNS[name]
    sql = f"INSERT OR IGNORE INTO {name} VALUES ({', '.join('?' * len(columns))})"
    batch: list[tuple] = []
    for row in rows:
        batch.append(row if isinstance(row, tuple) else tuple(row[c] for c in columns))
        if len(batch) >= 10_000:
            db.executemany(sql, batch)
            batch.clear()
    db.executemany(sql, batch)


def read_meta(path: Path) -> dict[str, str]:
    with closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)) as db:
        return dict(db.execute("SELECT key, value FROM meta"))


def set_meta(path: Path, key: str, value: str) -> None:
    with closing(_safe_write.connect(path)) as db:
        db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
        db.commit()


__all__ = ["AUTHORITY", "FORMAT", "VIEWS", "drop", "files_digest", "fill", "fingerprint",
           "index_path",
           "objects_digest", "read_meta", "set_meta", "write"]  # fmt: skip
