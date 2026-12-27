"""Building the query index from a repository, and telling when it is stale (0.65).

Sources: the runs that count (:mod:`opentine.repository._live_runs`: reachable as
``tine prune`` sees it, superseded snapshots left out) and their steps, every
``attestation`` and ``annotation`` object (monitor verdicts, oversight
decisions; prune treats each as a root), the lineage
folder ``.tine/lineage`` (variants, edges and the eval verdicts filed under
``evals/``) and any eval folder given with ``--evals DIR`` (its
``verdicts.jsonl``), and the experiment manifests and reproduce reports of
``.tine/experiments`` and each ``--experiments DIR``
(:mod:`opentine.query.experiments`), and the elicitation links of
``.tine/elicit/links`` (:mod:`opentine.query.research`). Both kinds of folder are remembered in
``meta``, so the staleness check and the next rebuild read the same ones.

Objects never change, so an update (``fresh=False``) starts from the index there
is: it deletes the rows of objects that went away or stopped counting, and reads
only objects stored since. Clustering the transcripts reads every run whatever
changed, so ``transcript_clusters`` is filled by a rebuild, or by the first
statement that names it (:func:`fill_clusters`).
"""

from __future__ import annotations

import itertools
import json
import sqlite3
from contextlib import closing
from functools import partial
from pathlib import Path
from typing import Any

from opentine.query import experiments as qx
from opentine.query import index as qi
from opentine.query import research as qe
from opentine.query import rows as qr
from opentine.query import uplift as qu
from opentine.repository import _link_cache as lc
from opentine.repository._live_runs import live, roots_digest


def _lineage_files(store: Path) -> dict[str, bytes]:
    from opentine._lineage import read_folder

    folder = store / "lineage"
    return read_folder(folder) if folder.is_dir() else {}


def eval_files(store: Path, dirs: list[str]) -> dict[str, bytes]:
    """``{source: bytes}``: lineage ``evals/*.jsonl`` and each DIR's ``verdicts.jsonl``."""
    out = {f"lineage/{name}": raw for name, raw in _lineage_files(store).items()
           if name.startswith("evals/") and name.endswith(".jsonl")}  # fmt: skip
    for folder in dirs:
        path = Path(folder) / "verdicts.jsonl"
        if path.is_file():
            out[path.as_posix()] = path.read_bytes()
    return out


def eval_source(store: Path, source: str) -> Path:
    return store / source if source.startswith("lineage/") else Path(source)


def sources(store: Path, dirs: list[str], exps: list[str]) -> dict[str, str]:
    lineage = _lineage_files(store)
    return {"lineage": qi.files_digest(lineage),
            "evals": json.dumps({"dirs": dirs, "digest": qi.files_digest(eval_files(store, dirs))},
                                sort_keys=True),
            "experiments": json.dumps({"dirs": exps, "digest": qi.files_digest(
                qx.experiment_files(store, exps))}, sort_keys=True),
            "elicit": qi.files_digest(qe.elicit_files(store)),
            "trends": qu.trust_digest(store)}  # fmt: skip


_KINDS = ("attestation:", "annotation:")
CLUSTERS = "transcript_clusters"


def _read_chunk(repo: Any, oids: list[str],
                known: dict[str, dict] | None = None) -> dict[str, list[tuple]]:  # fmt: skip
    """Rows of *oids* as tuples (a worker's job; opens its own repository)."""
    repo = lc.opened(repo)
    read = qr.fast_reader(repo)
    known = dict(known or {})
    out: dict[str, list[tuple]] = {}
    for oid in oids:
        for name, rows in qr.object_rows(repo, oid, read, known).items():
            columns = qr.COLUMNS[name]
            out.setdefault(name, []).extend(tuple(r[c] for c in columns) for r in rows)
    return out


def _known_steps(path: Path, cache: lc.LinkCache, runs: list[str]) -> dict[str, dict[str, Any]]:
    """The indexed rows of steps that *runs* share with a run already in the index."""
    columns = qr.COLUMNS["steps"]
    wanted = sorted({step for run in runs for step in lc.unpack(cache.events(run))})
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        found = (db.execute("SELECT * FROM steps WHERE oid = ? LIMIT 1", (s,)).fetchone()
                 for s in wanted)  # fmt: skip
        return {row[0]: dict(zip(columns, row, strict=True)) for row in found if row}


def _indexed(path: Path) -> set[str] | None:
    """The objects the index covers, or ``None`` when it cannot be updated in place."""
    if not path.is_file():
        return None
    try:
        if qi.read_meta(path).get("format") != qi.FORMAT:
            return None
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
            return {oid for (oid,) in db.execute("SELECT oid FROM indexed")}
    except sqlite3.Error:
        return None


def build(repo: Any, dirs: list[str] | None = None, *, workers: int | None = None,
          experiments: list[str] | None = None, fresh: bool = True,
          clusters: bool = True) -> dict:  # fmt: skip
    """Write the index; ``{"path", "counts"}``. Objects are read in chunks, in order.

    *experiments* ``None`` keeps the remembered experiment folders. *fresh*
    ``False`` updates an index of this format, else it is built from nothing.
    """
    store = Path(repo.path)
    path = qi.index_path(store)
    dirs = sorted({Path(d).resolve().as_posix() for d in dirs or []})
    exps = remembered_dirs(store, "experiments") if experiments is None else experiments
    exps = sorted({Path(d).resolve().as_posix() for d in exps})
    fingerprint = qi.fingerprint(store)
    now = live(repo, workers=workers, fresh=fresh)
    wanted = {*now.runs, *(oid for oid in now.reachable if oid.startswith(_KINDS))}
    before = None if fresh else _indexed(path)
    added = sorted(wanted - (before or set()))
    files = {"evals": [r for source, raw in sorted(eval_files(store, dirs).items())
                       for r in qr.verdict_lines(source, raw)],
             **qr.lineage_rows(_lineage_files(store)),
             **qu.trend_rows(store, _lineage_files(store)),
             **qx.rows(qx.experiment_files(store, exps)),
             **qe.rows(qe.elicit_files(store)), CLUSTERS: [],
             "superseded_runs": [{"oid": o, "run": r}
                                 for o, r in now.superseded.items()]}  # fmt: skip
    meta = {"fingerprint": fingerprint, "objects": qi.objects_digest(now.cache.stored),
            "roots": now.roots, "problems": json.dumps(now.problems), "clusters": "pending",
            **sources(store, dirs, exps)}  # fmt: skip
    if before is None:
        keep, chunks = None, lc.in_chunks(_read_chunk, repo, added, workers)
    else:

        def keep(db: sqlite3.Connection) -> None:
            qi.drop(db, files, before - wanted)

        known = _known_steps(path, now.cache, [oid for oid in added if oid.startswith("run:")])
        job = partial(_read_chunk, known=known)
        chunks = lc.in_chunks(job, repo, added, workers)
    counts = qi.write(path, itertools.chain(chunks, [files]), meta, keep=keep, indexed=added)
    if clusters:
        counts = fill_clusters(repo)
    return {"path": path.as_posix(), "counts": counts}


def fill_clusters(repo: Any) -> dict[str, int]:
    """Cluster the indexed runs unless the index already holds their clusters; the row counts."""
    from opentine.query.transcripts import cluster_rows

    path = qi.index_path(Path(repo.path))
    for _ in range(3):  # again when the index was replaced meanwhile; else it stays pending
        meta = qi.read_meta(path)
        if meta.get("clusters") != "pending":
            break
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
            runs = [oid for (oid,) in db.execute("SELECT oid FROM runs ORDER BY oid")]
        rows = cluster_rows(repo, runs)[CLUSTERS]
        qi.fill(path, CLUSTERS, rows, "clusters", "built", read_from=meta)
    return {name: int(n) for name, n in json.loads(qi.read_meta(path)["counts"]).items()}


def usable(repo: Any) -> bool:
    """Whether the index is there and in this version's format."""
    return _indexed(qi.index_path(Path(repo.path))) is not None


def remembered_dirs(store: Path, key: str = "evals") -> list[str]:
    path = qi.index_path(store)
    if not path.is_file():
        return []
    try:
        return list(json.loads(qi.read_meta(path).get(key, "{}")).get("dirs", []))
    except (ValueError, AttributeError):
        return []


def staleness(repo: Any, *, exact: bool = False) -> dict[str, Any]:
    """``{"exists", "stale", "reasons"}``; *exact* compares object ids even on a stat match."""
    store = Path(repo.path)
    path = qi.index_path(store)
    if not path.is_file():
        return {"exists": False, "stale": True, "reasons": ["the index has not been built"]}
    meta = qi.read_meta(path)
    reasons = []
    if meta.get("format") != qi.FORMAT:
        reasons.append("the index was written in another format")
    dirs = remembered_dirs(store)
    now = sources(store, dirs, remembered_dirs(store, "experiments"))
    for key, why in (("lineage", "the lineage folder changed"),
                     ("evals", "an eval folder changed"),
                     ("experiments", "an experiment folder changed"),
                     ("elicit", "the elicitation folder changed"),
                     ("trends", "the pinned key roles changed")):  # fmt: skip
        if meta.get(key) != now[key]:
            reasons.append(why)
    reasons += [f"not every root could be read: {why}"
                for why in json.loads(meta.get("problems", "[]"))]  # fmt: skip
    fingerprint = qi.fingerprint(store)
    if exact or meta.get("fingerprint") != fingerprint:
        if meta.get("objects") != qi.objects_digest(repo.iter_oids()):
            reasons.append("objects were added or removed since the build")
        elif meta.get("roots") != roots_digest(repo):
            reasons.append("refs, logs or records changed since the build")
        elif meta.get("fingerprint") != fingerprint and not reasons:
            qi.set_meta(path, "fingerprint", fingerprint)  # repacked, same objects
    return {"exists": True, "stale": bool(reasons), "reasons": reasons}


__all__ = [
    "CLUSTERS",
    "build",
    "eval_files",
    "eval_source",
    "fill_clusters",
    "remembered_dirs",
    "sources",
    "staleness",
    "usable",
]
