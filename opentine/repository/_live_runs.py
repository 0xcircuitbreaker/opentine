"""Which stored runs count: what a query, a total or a corpus over a repository covers.

A recorder stores a whole run object at each step it takes, so the object store
also holds every earlier snapshot of a run: the same steps under another id.
Counting every stored run counts those steps again. The runs that count are

* reachable, by the same roots and the same walk as ``tine prune``
  (:mod:`._prune_roots`): refs of every namespace, reflogs, holds, annotations
  and attestations, worktrees, git trailers and notes;
* and not superseded: a snapshot that only history (a reflog or the op log)
  still names, whose recording has a later reachable snapshot starting with the
  same steps, is left out. ``tine prune`` keeps it for ``tine undo`` until the
  reflog expires. One that a ref, a hold or a record names stays.

A fork is a run of its own, and shares its parent's steps by id. Add up steps by
id, once each, for what the repository spent.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from opentine.repository import _link_cache
from opentine.repository._prune_roots import all_roots, file_roots, reachable


@dataclass
class Live:
    """*runs* that count, and everything *reachable*, in one state of the repository."""

    runs: list[str]
    reachable: set[str]
    superseded: set[str]
    cache: _link_cache.LinkCache
    roots: str
    problems: list[str]


def _roots(repo: Any) -> tuple[set[str], set[str], list[str]]:
    """Every root, those that are not history, and what could not be read."""
    problems: list[str] = []
    current = all_roots(repo, history=False, problems=problems)
    past = file_roots(repo.path, history=True, problems=problems)
    return current | past, current, problems


def _digest(everything: set[str], current: set[str]) -> str:
    lines = "\n".join([*sorted(everything), "current", *sorted(current)])
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def roots_digest(repo: Any) -> str:
    """A digest of every root; it reads refs, logs and records, no objects."""
    return _digest(*_roots(repo)[:2])


def _superseded(cache: _link_cache.LinkCache, runs: list[str], unnamed: set[str]) -> set[str]:
    """Those *unnamed* runs whose recording has a later snapshot among *runs*."""
    recordings: dict[str, list[tuple]] = {}
    for run in runs:
        snapshot = cache.snapshots.get(_link_cache.pack(run))
        if snapshot:
            recording, events, ended, finished = snapshot
            recordings.setdefault(recording, []).append((events, ended, finished, run))
    out: set[str] = set()
    for rows in recordings.values():
        latest: list[bytes] = []  # event lists no later snapshot continues
        for *_, run in sorted(rows, reverse=True) if len(rows) > 1 else ():
            steps = cache.events(run)
            if not any(later.startswith(steps) for later in latest):
                latest.append(steps)
            elif run in unnamed:
                out.add(run)
    return out


def live(repo: Any, *, workers: int | None = 1, fresh: bool = False) -> Live:
    """The runs that count now. *fresh* does not trust the link cache."""
    cache = _link_cache.load(repo, workers=workers, fresh=fresh)
    everything, current, problems = _roots(repo)
    kept = reachable(repo, everything, cache.of)
    runs = sorted(oid for oid in kept if oid.startswith("run:"))
    named = reachable(repo, current, cache.of)
    dropped = _superseded(cache, runs, set(runs) - named)
    return Live([run for run in runs if run not in dropped], kept, dropped, cache,
                _digest(everything, current), problems)  # fmt: skip


def live_runs(repo: Any) -> list[str]:
    """The ids of the runs that count, sorted."""
    return live(repo).runs


def distinct_runs(repo: Any) -> list[str]:
    """Every stored run except superseded snapshots, sorted: reachable or not.

    For a corpus or a safety check, which must not lose a run because no ref
    names it. What a dropped snapshot holds, the run it became holds too.
    """
    cache = _link_cache.load(repo)
    runs = sorted(oid for oid in cache.stored if oid.startswith("run:"))
    named = reachable(repo, all_roots(repo, history=False, problems=[]), cache.of)
    dropped = _superseded(cache, runs, set(runs) - named)
    return [run for run in runs if run not in dropped]


__all__ = ["Live", "distinct_runs", "live", "live_runs", "roots_digest"]
