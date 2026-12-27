"""Which runs are experiments, and why they cannot be promoted as they stand.

A run is an experiment when any of these holds:

* **it is marked**: its metadata, or that of a run it was forked from, sets
  ``opentine.experimental`` or ``opentine.counterfactual``;
* **its history was edited**: it holds a step a fork replaced (``tine repo fork --set``,
  ``--unset`` or ``--edit-file``), so it answers to something that never happened;
* **it lives under** ``experiments/*``: a ref there names it, or the reflog says one
  did. A run that ``heads/*`` or ``runs/*`` held first is not an experiment because an
  experiment later started from it.

``tine promote`` refuses the first two for good: the way out is a new run. For the third
the run must be held under ``heads/*`` or ``runs/*`` and have been evaluated since: a
verified ``opentine.eval-run-result/1`` on it with ``experimental: false``
(:mod:`opentine._eval_result`). The reflog is local history that can expire, so this
guards against mistakes, not against someone who can rewrite ``.tine``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CODE = "promote.experimental-run"
MARKERS = ("opentine.experimental", "opentine.counterfactual")
MAX_ANCESTORS = 2048
_NORMAL = ("heads/", "runs/")
_TRIED = ("experiments/",)


@dataclass(frozen=True)
class Standing:
    """``marked``: why the run can never be promoted; ``ref``: the experiment ref that held it."""

    marked: str | None = None
    ref: str | None = None
    normal: bool = True  # held under heads/* or runs/* now

    @property
    def experimental(self) -> bool:
        return self.marked is not None or (self.ref is not None and not self.normal)


def _space(name: str) -> str:
    """*name* without ``remotes/<remote>/``: a fetched ref keeps its meaning."""
    parts = name.split("/", 2)
    return parts[2] if parts[0] == "remotes" and len(parts) == 3 else name


def _marked(repo: Any, run: str) -> str | None:
    from opentine.repository._annotations import load_run_annotation

    events: set[Any] | None = None
    current: Any = run
    seen: set[str] = set()
    while isinstance(current, str) and current not in seen and len(seen) < MAX_ANCESTORS:
        seen.add(current)
        try:
            payload = repo.get(current).payload()
        except (OSError, ValueError, LookupError):
            break  # an ancestor that was never fetched says nothing
        events = set(payload.get("events") or []) if events is None else events
        metadata, _tags = load_run_annotation(repo, current)
        for name in MARKERS:
            if metadata.get(name):
                return f"{current} is marked {name}"
        overrides = payload.get("fork_overrides")
        edit = overrides.get("edit") if isinstance(overrides, dict) else None
        if isinstance(edit, dict) and edit.get("edited_step") in events:
            return f"{run} holds {edit['edited_step']}, a step edited by a fork"
        edit = metadata.get("edit")
        if isinstance(edit, dict) and "edited_step" in edit:
            return f"{current} was forked with an edited step"
        current = payload.get("forked_from")
    return None


class History:
    """The refs of a repository now, and since when a run has been on one, read once."""

    def __init__(self, repo: Any) -> None:
        self.repo = repo
        self.held: dict[str, list[str]] = {}
        for name, oid in sorted(repo.list_refs().items()):
            self.held.setdefault(oid, []).append(name)
        self._since: dict[tuple[str, ...], dict[str, tuple[int, str]]] = {}

    def since(self, spaces: tuple[str, ...]) -> dict[str, tuple[int, str]]:
        """``{run: (time_ns, ref)}``: the first time a reflog under *spaces* names the run."""
        if spaces not in self._since:
            self._since[spaces] = self._read(spaces)
        return self._since[spaces]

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
                    at, run = row.get("time_ns"), row["new"]
                    if run and isinstance(at, str) and at.isdecimal():
                        found[run] = min(found.get(run, (int(at), name)), (int(at), name))
        return found


def standing(repo: Any, run: str, history: History | None = None) -> Standing:
    """How *run* stands: marked, held as an experiment, or a normal run."""
    history = history or History(repo)
    refs = history.held.get(run, [])
    normal = any(_space(name).startswith(_NORMAL) for name in refs)
    marked = _marked(repo, run)
    tried = history.since(_TRIED).get(run)
    now = [name for name in refs if _space(name).startswith(_TRIED)]
    if tried is None and not now:
        return Standing(marked, None, normal)
    before = history.since(_NORMAL).get(run)
    if before is not None and tried is not None and before[0] < tried[0]:
        return Standing(marked, None, normal)  # a normal run an experiment started from
    return Standing(marked, now[0] if now else tried[1], normal)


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
    held = standing(repo, run)
    if held.marked:
        why = f"{held.marked}; record the task again as a normal run and evaluate that"
    elif held.ref is None or (held.normal and evaluated(repo, run, signers)):
        return []
    elif held.normal:
        why = (f"{run} was an experiment ({held.ref}) and has no eval result signed by a "
               "trusted key since it became a normal run (tine eval run)")  # fmt: skip
    else:
        why = (f"{run} is an experiment ({held.ref}); keep it under heads/* "
               "(tine repo branch NAME RUN) and evaluate it there (tine eval run), or "
               "record the task again as a normal run")  # fmt: skip
    return [{"code": CODE, "detail": why}]


__all__ = ["CODE", "MARKERS", "History", "Standing", "evaluated", "refusals", "standing"]
