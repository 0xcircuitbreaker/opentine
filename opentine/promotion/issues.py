"""The disjoint-eval check of ``tine promote`` (0.94): a fix is not scored on its evidence.

When signed citations (:mod:`opentine._issue_addresses`) say the candidate's
variant addresses an issue, every eval the promotion reads (main, baseline and
holdout sides) must score items disjoint from the issue's evidence runs:

* the eval dataset was not derived from an evidence run: no evidence run is
  among its producing runs, followed through every recorded derivation and by
  content (the self-generated closure of :mod:`opentine._data_status`);
* no item of it holds the text of an evidence run: its item fingerprints
  (:mod:`opentine._data_fingerprint`), from derivation records signed by a key
  that is not an optimizer key, share none with the issue's fingerprints or the
  evidence runs' own prompts and final answers.

``promote.eval-overlaps-issue`` (a command-level code) is found when either
fails, and also when disjointness cannot be shown: the issue has no verified
record, an evidence run cannot be read, or the eval dataset has no derivation
record carrying its item fingerprints. It refuses under ``profile = "rsi"`` or
the trust bundle's pinned ``data.issue_disjoint`` rule (a bundle that does not
verify turns the rule on) and is advisory otherwise (owner decision D12).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine.promotion._types import Findings

CODE = "promote.eval-overlaps-issue"


def _dataset(folder: Path) -> str | None:
    from opentine._eval_run import read_verdicts

    try:
        rows = read_verdicts(Path(folder))
    except (OSError, ValueError):
        return None
    found = {r.get("dataset") for r in rows}
    return next(iter(found)) if len(found) == 1 else None


def _evidence(repo: Any, ident: str, out: list[str]) -> tuple[set[str], set[str]] | None:
    from opentine._issue_record import find, run_prints

    rows = [r for r in find(repo, ident) if r["verification"] == "verified"]
    if not rows:
        out.append(f"issue {ident} has no verified record, so its evidence is unknown")
        return None
    runs = {run for r in rows for run in r["evidence"]}
    prints = {fp for r in rows for fp in r["_claim"]["fingerprints"]}
    for run in sorted(runs):
        try:
            prints |= set(run_prints(repo, run))
        except (KeyError, OSError, ValueError) as exc:
            out.append(f"evidence run {run} of {ident} cannot be read: {exc}")
            return None
    return runs, prints


def overlaps(repo: Any, ident: str, digests: dict[str, str | None]) -> list[str]:
    """Why the evals named by ``{side: dataset digest}`` are not disjoint from *ident*."""
    from opentine._containment_records import blocks, role_state
    from opentine._data_status import _graph, closure

    out: list[str] = []
    found = _evidence(repo, ident, out)
    if found is None:
        return out
    runs, prints = found
    g = _graph(repo, None)
    shut = closure(g)
    for side, digest in sorted(digests.items()):
        side = {"evals": "candidate"}.get(side, side)
        if digest is None:
            out.append(f"the {side} eval names no single dataset")
            continue
        own = [
            d
            for d in g["derivs"]
            if d.get("output") == digest
            and isinstance(d.get("fingerprints"), list)
            and d["fingerprints"]
            and d.get("_signer")
            and blocks(role_state(repo, d["_signer"], "curator"))
        ]
        derived = sorted(set((shut.get(digest) or {}).get("self_generated") or []) & runs)
        if derived:
            out.append(f"the {side} eval dataset {digest} derives from evidence run(s) "
                       f"{', '.join(derived)} of {ident}")  # fmt: skip
        if not any(role_state(repo, d["_signer"], "curator") == "verified" for d in own):
            out.append(f"the {side} eval dataset {digest} has no derivation record with item "
                       f"fingerprints by a pinned curator key: disjointness from {ident} cannot "
                       "be shown")  # fmt: skip
        shared = {f for d in own for f in d["fingerprints"] if isinstance(f, str)} & prints
        if shared:
            out.append(f"the {side} eval dataset {digest} holds {len(shared)} text(s) of the "
                       f"evidence runs of {ident}")  # fmt: skip
    return out


def findings(policy: dict[str, Any], repo_path: Path | None, candidate: str,
             folders: dict[str, Path]) -> Findings:  # fmt: skip
    """``(refusals, advisories)`` of the disjoint-eval check for *candidate*."""
    from opentine._data_rules import rules
    from opentine._issue_addresses import addressed
    from opentine.promotion.judges import _repo

    repo = _repo(repo_path)
    if repo is None:
        return [], []
    cited = addressed(repo, candidate)
    if not cited:
        return [], []
    required = bool(rules(repo.path, policy.get("profile")).get("issue_disjoint"))
    digests = {side: _dataset(folder) for side, folder in folders.items() if folder is not None}
    rows = [{"code": CODE if required else f"advisory:{CODE}", "detail": why}
            for ident in cited for why in overlaps(repo, ident, digests)]  # fmt: skip
    return (rows, []) if required else ([], rows)


__all__ = ["CODE", "findings", "overlaps"]
