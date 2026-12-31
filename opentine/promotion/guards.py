"""Repository guards ``tine promote`` runs before the statistics gate (0.57).

Three refusals tie promotion to the rest of a self-improving agent loop:

- ``promote.key-separation``: the promoting key also holds a scorer, dataset,
  verdict or approver key in the repository's key-role policy
  (``.tine/key-roles.toml``, the same check as ``tine key lint``). With no
  policy file nothing is refused.
- ``promote.loop-stopped``: ``--loop LOOP`` names a loop with a stop in its
  coord record (``tine loop stop``). A stopped loop's candidates cannot move a
  label; reverting stays allowed. The loop is also read from the candidate
  run's metadata (``opentine.loop``, or an ``opentine.task`` generation), so
  a stopped loop's candidate is refused without ``--loop`` too.
- ``promote.experimental-run``: the candidate is an experiment: marked, holding an edited
  step, or kept under ``experiments/*`` and not evaluated as a normal run since
  (:mod:`opentine._experimental`). Only an eval signer of the policy clears it.
- ``promote.eval-unbound``: the repository holds the candidate, and an eval of it does
  tie its outputs to that run: its ``result.json`` counts them ``unchecked``, or it has
  none and the policy sets ``require_result``. A folder without one, as 0.99.18 and
  ``opentine.loops.run_eval`` write, is the advisory ``eval.unbound`` otherwise, and so
  is either finding about a baseline.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from opentine.promotion.checks import refusal
from opentine.repository._types import ObjectReader


def key_separation(repo_path: Path | None, signer: str) -> list[dict[str, str]]:
    from opentine._key_roles import KeyRoleError, check_separation
    from opentine.repo import Repo

    if repo_path is None:
        return []
    try:
        store = Repo.open(repo_path).path
    except (OSError, ValueError):  # no repository, so no key-role policy to apply
        return []
    try:
        check_separation(store, signer)
    except KeyRoleError as exc:
        return [refusal("promote.key-separation", str(exc))]
    return []


def loop_stopped(repo_path: Path | None, loop: str | None,
                 candidate: str | None = None) -> list[dict[str, str]]:  # fmt: skip
    from opentine.promotion.pins import run_loops

    if repo_path is None:
        if loop:
            raise ValueError("--loop needs a repository")
        return []
    loops = ({loop} if loop else set()) | run_loops(repo_path, candidate or "")
    if not loops:
        return []
    from opentine.coord import _loop_stop
    from opentine.repo import Repo

    repo = Repo.open(repo_path)
    out = []
    for name in sorted(loops):
        state = _loop_stop.loop_state(repo, name)
        if state.get("status") == "stopped":
            out.append(refusal("promote.loop-stopped",
                               f"loop {name} was stopped by {state.get('signer')} "
                               f"({state.get('verification')})"))  # fmt: skip
    return out


def experimental(repo_path: Path | None, candidate: str | None,
                 signers: list[str]) -> list[dict[str, str]]:  # fmt: skip
    from opentine import _experimental
    from opentine._eval_result import open_store

    repo = open_store(repo_path) if repo_path is not None else None
    if repo is None or not candidate:
        return []
    return _experimental.refusals(repo, candidate, set(signers))


def _unbound(repo: ObjectReader, folder: Path) -> tuple[str, bool] | None:
    """Why nothing ties *folder*'s outputs to the runs of it that *repo* holds, and
    whether its own result says so; ``None`` when something does."""
    from opentine._eval_result import load_claim
    from opentine._eval_run import read_verdicts

    try:
        held = {row["run"] for row in read_verdicts(folder)}
        held = {run for run in held if run.startswith("run:") and repo.has(run)}
        if not held:
            return None
        claim = load_claim(folder)
        if claim is None:
            return "has no result.json", False
        open_ = [row["run"] for row in claim["runs"] if row["unchecked"] and row["run"] in held]
    except (OSError, ValueError, LookupError, TypeError, AttributeError):
        return None  # promote.eval-invalid says so
    return (f"did not check the outputs against {open_[0]}", True) if open_ else None


def bound(repo_path: Path | None, folders: Sequence[Path], advisories: list[dict[str, str]],
          required: bool = False) -> list[dict[str, str]]:  # fmt: skip
    """Refusals for the candidate folders of ``(baseline, candidate, ...)``, else advisories."""
    from opentine._eval_result import open_store

    repo = open_store(repo_path) if repo_path is not None else None
    out: list[dict[str, str]] = []
    if repo is None:
        return out
    for at, folder in enumerate(folders):
        if found := _unbound(repo, Path(folder)):
            detail = f"{Path(folder).as_posix()} {found[0]}; run `tine eval run --repo` here"
            if at % 2 and (found[1] or required):
                out.append(refusal("promote.eval-unbound", detail))
            else:
                advisories.append({"code": "advisory:eval.unbound", "detail": detail})
    return out


def guards(repo_path: Path | None, signer: str, loop: str | None, candidate: str | None = None,
           policy: dict[str, Any] | None = None, folders: Sequence[Path] = (),
           advisories: list[dict[str, str]] | None = None) -> list[dict[str, str]]:  # fmt: skip
    policy, notes = policy or {}, [] if advisories is None else advisories
    return (key_separation(repo_path, signer) + loop_stopped(repo_path, loop, candidate)
            + experimental(repo_path, candidate, policy.get("eval_signers") or [])
            + bound(repo_path, folders, notes, bool(policy.get("require_result"))))  # fmt: skip


def late(repo_path: Path | None, candidate: str, label: str, record: dict[str, Any],
         evals: Path | None) -> list[dict[str, str]]:  # fmt: skip
    """Quarantined memory (0.61) and the k-of-n oversight gate (0.64)."""
    if repo_path is None:
        return []
    from opentine._memory_quarantine import promote_refusals as memory
    from opentine._oversight_gate import promote_refusals as oversight

    return memory(repo_path, candidate) + oversight(
        repo_path, candidate, label, previous=record["current"],
        sequence=len(record["history"]), evals=evals)  # fmt: skip


__all__ = ["bound", "experimental", "guards", "key_separation", "late", "loop_stopped"]
