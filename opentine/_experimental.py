"""Which runs are experiments, and why they cannot be promoted as they stand.

A run is an experiment when any of these holds:

* **it is marked**: a version of its metadata, the current one or an earlier one, sets
  ``opentine.experimental`` or ``opentine.counterfactual``;
* **its history was edited**: it holds a step a fork replaced (``tine repo fork --set``,
  ``--unset`` or ``--edit-file``), so it answers to something that never happened;
* **it lives under** ``experiments/*``: a ref there names it, or the reflog says one
  did. A run that ``heads/*`` or ``runs/*`` held first is not an experiment because an
  experiment later started from it.

Each holds for a run made from such a run as well, by a fork, a merge or a cherry-pick
(:mod:`opentine._experimental_lineage`): it keeps that run's steps under another id.

``tine promote`` refuses the first two for good: the way out is a new run. For the third
the run must be held under ``heads/*`` or ``runs/*`` and have been evaluated since: a
verified ``opentine.eval-run-result/1`` on it with ``experimental: false``
(:mod:`opentine._eval_result`), whatever the scores: how good a run must be is for the
policy and the floor. The reflog is local history that can expire and that no copy of
the repository carries, so this guards against mistakes, not against someone who can
rewrite ``.tine``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from opentine._experimental_lineage import Lineage, holders, lineage, metadata_versions, payload_of

CODE = "promote.experimental-run"
MARKERS = ("opentine.experimental", "opentine.counterfactual")
_NORMAL = ("heads/", "runs/")
_TRIED = ("experiments/",)


@dataclass(frozen=True)
class Standing:
    """``marked``: why the run can never be promoted; ``ref``: the experiment ref that held it."""

    marked: str | None = None
    ref: str | None = None
    normal: bool = True  # held under heads/* or runs/* now
    source: str | None = None  # the run that ref held: this one, or one it was made from

    @property
    def experimental(self) -> bool:
        return self.marked is not None or (self.ref is not None and not self.normal)


def _space(name: str) -> str:
    """*name* without ``remotes/<remote>/``: a fetched ref keeps its meaning."""
    parts = name.split("/", 2)
    return parts[2] if parts[0] == "remotes" and len(parts) == 3 else name


def _marked(repo: Any, run: str, line: Lineage) -> str | None:
    for oid, payload in line.runs.items():
        for metadata in metadata_versions(repo, oid):
            for name in MARKERS:
                if metadata.get(name):
                    return f"{oid} is marked {name}"
            edit = metadata.get("edit")
            if isinstance(edit, dict) and "edited_step" in edit:
                return f"{oid} was forked with an edited step"
        if (step := _edited(payload)) in line.events:
            return f"{run} holds {step}, a step edited by a fork"
    return None


def _edited(payload: dict[str, Any]) -> str | None:
    overrides = payload.get("fork_overrides")
    edit = overrides.get("edit") if isinstance(overrides, dict) else None
    step = edit.get("edited_step") if isinstance(edit, dict) else None
    return step if isinstance(step, str) else None


class History:
    """The refs of a repository now, and since when a run has been on one, read once."""

    def __init__(self, repo: Any) -> None:
        self.repo = repo
        self.held: dict[str, list[str]] = {}
        for name, oid in sorted(repo.list_refs().items()):
            self.held.setdefault(oid, []).append(name)
        self.judged: dict[str, Standing] = {}
        self.judging: set[str] = set()  # two runs may hold copies of each other's steps
        self._since: dict[tuple[str, ...], dict[str, tuple[int, str]]] = {}

    def since(self, spaces: tuple[str, ...]) -> dict[str, tuple[int, str]]:
        """``{run: (time_ns, ref)}``: the first time a reflog under *spaces* names the run."""
        if spaces not in self._since:
            self._since[spaces] = self._read(spaces)
        return self._since[spaces]

    def normal(self, run: str) -> bool:
        """Whether a ref under ``heads/*`` or ``runs/*`` holds *run*, or once did."""
        names = self.held.get(run, [])
        return run in self.since(_NORMAL) or any(_space(n).startswith(_NORMAL) for n in names)

    def _read(self, spaces: tuple[str, ...]) -> dict[str, tuple[int, str]]:
        from opentine.repository._reflog import read_reflog

        root = self.repo.path / "logs"
        found: dict[str, tuple[int, str]] = {}
        for folder in (*(space.rstrip("/") for space in spaces), "remotes"):
            for path in sorted((root / folder).rglob("*")) if (root / folder).is_dir() else []:
                name = path.relative_to(root).as_posix()
                if not _space(name).startswith(spaces) or not path.is_file():
                    continue
                for row in read_reflog(self.repo.path, name):
                    at, run = row.get("time_ns"), row.get("new")
                    if isinstance(run, str) and run and isinstance(at, str) and at.isdecimal():
                        found[run] = min(found.get(run, (int(at), name)), (int(at), name))
        return found


def _tried(history: History, run: str) -> str | None:
    """The ``experiments/*`` ref that held *run*, unless a normal ref held it first."""
    tried = history.since(_TRIED).get(run)
    now = [name for name in history.held.get(run, []) if _space(name).startswith(_TRIED)]
    if tried is None and not now:
        return None
    before = history.since(_NORMAL).get(run)
    if before is not None and tried is not None and before[0] < tried[0]:
        return None  # a normal run an experiment started from
    return now[0] if now else tried[1]


def _picked(repo: Any, run: str, line: Lineage, history: History) -> Standing:
    """What the runs that hold the steps copied into *run* say about it.

    A step some normal run holds is that run's, though an experiment shares it.
    """
    found = Standing()
    for event, runs in holders(repo, line.picked).items():
        for oid in runs:
            if (step := _edited(payload_of(repo, oid))) in line.events:
                return Standing(f"{run} holds a copy of {step}, a step edited by a fork")
        seen = [(oid, standing(repo, oid, history)) for oid in runs if oid not in history.judging]
        if any(history.normal(oid) and not (s.marked or s.ref) for oid, s in seen):
            continue
        marked = next((s.marked for _oid, s in seen if s.marked), None)
        if marked:
            return Standing(f"{run} holds a copy of {event}: {marked}")
        found = next((s for _oid, s in seen if s.ref), found)
    return found


def standing(repo: Any, run: str, history: History | None = None) -> Standing:
    """How *run* stands: marked, held or made from an experiment, or a normal run."""
    history = history or History(repo)
    if run not in history.judged:
        history.judging.add(run)
        line = lineage(repo, run)
        marked, source = _marked(repo, run, line), Standing()
        if marked is None and line.picked:
            source = _picked(repo, run, line, history)
        tried = ((oid, _tried(history, oid)) for oid in line.runs)
        oid, ref = next((row for row in tried if row[1]), (source.source, source.ref))
        normal = any(_space(name).startswith(_NORMAL) for name in history.held.get(run, []))
        history.judging.discard(run)
        history.judged[run] = Standing(marked or source.marked, ref, normal, oid)
    return history.judged[run]


def evaluated(repo: Any, run: str, signers: set[str] | None = None) -> bool:
    """Whether *run* holds a verified eval result made while it was a normal run."""
    from opentine._eval_result import RUN_RESULT
    from opentine.promotion.pins import _who

    for oid in repo.attestations_for(run):
        payload = repo.get(oid).payload()
        claim = payload.get("claim") if isinstance(payload, dict) else None
        if not isinstance(claim, dict) or claim.get("schema") != RUN_RESULT:
            continue
        if claim.get("run") != run or claim.get("experimental") is not False:
            continue
        who = _who(payload)
        if who is not None and (signers is None or who in signers):
            return True
    return False


def refusals(repo: Any, run: str, signers: set[str] | None = None) -> list[dict[str, str]]:
    """``promote.experimental-run`` when *run* is an experiment not yet cleared."""
    if not run.startswith("run:"):
        return []  # the ref update says what a promotion must name
    held = standing(repo, run)
    if held.marked:
        why = f"{held.marked}; record the task again as a normal run and evaluate that"
    elif held.ref is None or (held.normal and evaluated(repo, run, signers)):
        return []
    elif held.normal:
        was = ("was an experiment" if held.source == run else
               f"was made from {held.source}, an experiment")  # fmt: skip
        by = " signed by a trusted key" if signers is not None else ""
        why = (f"{run} {was} ({held.ref}) and has no eval result{by} since it became a "
               "normal run (tine eval run)")  # fmt: skip
    else:
        why = (f"{run} is an experiment ({held.ref}); keep it under heads/* "
               "(tine repo branch NAME RUN) and evaluate it there (tine eval run), or "
               "record the task again as a normal run")  # fmt: skip
    return [{"code": CODE, "detail": why}]


__all__ = ["CODE", "MARKERS", "History", "Standing", "evaluated", "refusals", "standing"]
