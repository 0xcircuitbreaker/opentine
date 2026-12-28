"""Which stored runs count: what a query, a total or a corpus over a repository covers.

A recorder stores a whole run object at each step it takes, so the object store
also holds every earlier snapshot of a run: the same steps under another id.
Counting every stored run counts those steps again. The runs that count are

* reachable, by the same roots and the same walk as ``tine prune``
  (:mod:`._prune_roots`): refs of every namespace, reflogs, holds, annotations
  and attestations, worktrees, git trailers and notes;
* and not superseded: a snapshot whose recording has a later reachable snapshot
  starting with the same steps is left out. ``tine prune`` keeps it, because a
  reflog, an annotation, an attestation or a commit trailer names it. One that a
  ref or a hold names itself stays: somebody asked for that run. (A
  ``remotes/`` ref only says where another repository was, and a ``runs/`` ref is
  written by every import, so neither counts as asking.)

A corpus asks for more before it leaves a run out: see :func:`distinct_runs`.

A fork is a run of its own, and shares its parent's steps by id. Add up steps by
id, once each, for what the repository spent.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from opentine.repository import _link_cache
from opentine.repository._holds import held_oids, holds_path
from opentine.repository._prune_roots import all_roots, reachable


@dataclass
class Live:
    """*runs* that count, and everything *reachable*, in one state of the repository."""

    runs: list[str]
    reachable: set[str]
    superseded: dict[str, str]  # each snapshot left out: the run it became
    cache: _link_cache.LinkCache
    roots: str
    problems: list[str]


def _asked_for(repo: Any, problems: list[str]) -> set[str]:
    """What a ref of this repository or a hold names itself."""
    named: set[str] = set()
    try:
        written = ("remotes/", "runs/")
        named.update(o for ref, o in repo.list_refs().items() if not ref.startswith(written))
        named.update(held_oids(holds_path(repo)))
    except (OSError, ValueError) as exc:
        problems.append(str(exc))
    return named


def _roots(repo: Any) -> tuple[set[str], set[str], list[str]]:
    """Every root, what is asked for by name, and what could not be read."""
    problems: list[str] = []
    everything = all_roots(repo, problems=problems)
    asked = _asked_for(repo, problems)
    return everything, asked, list(dict.fromkeys(problems))


def _digest(everything: set[str], asked: set[str]) -> str:
    lines = "\n".join([*sorted(everything), "asked for", *sorted(asked)])
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def roots_digest(repo: Any) -> str:
    """A digest of every root; it reads refs, logs and records, no objects."""
    return _digest(*_roots(repo)[:2])


def _superseded(
    cache: _link_cache.LinkCache, runs: list[str], keep: set[str], *, same_content: bool = False
) -> dict[str, str]:
    """``{snapshot: the run it became}`` among *runs*, never one in *keep*.

    Of snapshots with the same steps, one in *keep* is the run and the others its
    snapshots. *same_content* also asks that the two agree on every other field.
    """
    recordings: dict[str, list[tuple[Any, ...]]] = {}
    for run in runs:
        if snapshot := cache.snapshots.get(_link_cache.pack(run)):
            recording, content, events, ended, finished = snapshot
            rank = (events, run in keep, ended, finished, run)
            recordings.setdefault(content if same_content else recording, []).append(rank)
    out: dict[str, str] = {}
    for rows in recordings.values():
        latest: list[tuple[bytes, str]] = []  # runs whose steps no later snapshot continues
        for *_, run in sorted(rows, reverse=True) if len(rows) > 1 else ():
            steps = cache.events(run)
            became = next((later for held, later in latest if held.startswith(steps)), None)
            if became is None:
                latest.append((steps, run))
            elif run not in keep:
                out[run] = became
    return out


def live(repo: Any, *, workers: int | None = 1, fresh: bool = False) -> Live:
    """The runs that count now. *fresh* does not trust the link cache."""
    cache = _link_cache.load(repo, workers=workers, fresh=fresh)
    everything, asked, problems = _roots(repo)
    kept = reachable(repo, everything, cache.of)
    runs = sorted(oid for oid in kept if oid.startswith("run:"))
    dropped = _superseded(cache, runs, asked)
    return Live([run for run in runs if run not in dropped], kept, dropped, cache,
                _digest(everything, asked), problems)  # fmt: skip


def live_runs(repo: Any) -> list[str]:
    """The ids of the runs that count, sorted."""
    return live(repo).runs


def _stored(repo: Any) -> tuple[_link_cache.LinkCache, list[str]]:
    cache = _link_cache.load(repo)
    return cache, sorted(oid for oid in cache.stored if oid.startswith("run:"))


def distinct_runs(repo: Any) -> list[str]:
    """Every stored run except superseded snapshots, sorted: reachable or not.

    For a corpus or a safety check, which must not lose a run because no ref names
    it, nor any text. A run is dropped only for one that starts with the same steps
    and agrees on every field but those that grow (:func:`._link_cache._snapshot`),
    so what it holds, the run it became holds too. One that a record names stays:
    an evaluation or a flag is about that run id.
    """
    cache, runs = _stored(repo)
    imported = {oid for ref, oid in repo.list_refs().items() if ref.startswith("runs/")}
    roots = all_roots(repo, history=False, problems=[]) - (imported - _asked_for(repo, []))
    named = reachable(repo, roots, cache.of)
    dropped = _superseded(cache, runs, named, same_content=True)
    return [run for run in runs if run not in dropped]


def earlier_snapshots(repo: Any) -> set[str]:
    """Stored runs that add nothing to a search which also returns the run they became."""
    cache, runs = _stored(repo)
    return set(_superseded(cache, runs, _asked_for(repo, []), same_content=True))


__all__ = ["Live", "distinct_runs", "earlier_snapshots", "live", "live_runs", "roots_digest"]
