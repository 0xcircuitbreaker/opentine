"""Where an imported run goes: its own ``runs/<digest>`` ref, or the ref a caller names.

An import is somebody else's session. It used to advance ``heads/main``, so
importing a trace replaced the run a repository was working from. Now:

* **No ref named** (``ref=None``): the run is stored under ``runs/<digest>``, a
  ref named by the run itself. It never moves, two imports cannot collide on it,
  and it keeps the run from ``gc`` as any ref does. ``heads/main`` is left alone;
  only when the repository has none does it start at the imported run, because
  every command that takes a ref defaults to it and a first import would
  otherwise leave ``tine log`` empty.
* **A ref named**: it moves only when the run it holds is continued by the new
  one (``descends``), unless *force*. Library callers that pass a ref as text,
  and the importers with refs of their own, move it as they always did.

Importing the same session twice finds the run already stored
(:mod:`opentine._import_known`) and keeps it, so nothing is counted twice.
"""

from __future__ import annotations

from typing import Any

from opentine.repository._descent import descends
from opentine.repository._protected_refs import refuse_protected
from opentine.repository._ref_retry import RefCasMismatch
from opentine.repository._refs import is_own, own_run_ref
from opentine.repository._write_batch import flush

MAIN = "heads/main"


class ImportTarget:
    """One import's destination; :attr:`refs` lists what it wrote."""

    def __init__(self, ref: str | None, *, force: bool = False) -> None:
        self.named, self.force = ref, force
        self.ref = ref  # the run's ref, known for sure once published
        self.refs: list[str] = []
        self.reused = False

    def check(self) -> None:
        """Refuse a name no import may move, before any object is written."""
        refuse_protected(self.named)
        if self.named and is_own(self.named):
            raise ValueError(f"--ref {self.named}: runs/ refs are written by the import itself")

    def publish(self, repo: Any, run_id: str) -> None:
        """Point the destination at the finished *run_id*."""
        self.check()
        flush(repo)
        if self.named is not None:
            before = repo.read_ref(self.named)
            repo.update_ref_rebase(self.named, lambda current: self._move(repo, current, run_id))
            self.refs = [] if before == run_id else [self.named]
            return
        self.ref = own_run_ref(run_id)
        if repo.read_ref(self.ref) is None:
            repo.update_ref_rebase(self.ref, lambda _current: run_id)
            self.refs = [self.ref]
        if repo.read_ref(MAIN) is None:
            try:
                repo.update_ref(MAIN, run_id, expected_old=None)
                self.refs.append(MAIN)
            except RefCasMismatch:
                pass  # another writer started heads/main first: it is theirs

    def _move(self, repo: Any, current: str | None, run_id: str) -> str:
        if current and not self.force and not descends(repo, current, run_id):
            raise ValueError(
                f"{self.named} holds {current}, which the imported run does not continue; "
                "pass --force to replace it, or leave --ref out to store the import under runs/"
            )
        return run_id


def as_target(ref: str | None | ImportTarget) -> ImportTarget:
    """A library caller's *ref* as a target: a name moves unconditionally."""
    return ref if isinstance(ref, ImportTarget) else ImportTarget(ref, force=True)


__all__ = ["MAIN", "ImportTarget", "as_target"]
