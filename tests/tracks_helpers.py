"""Drift-track fixtures for the 0.93 tests: track evals, lineages, a signed registry.

Each variant cites two signed exact-scored evals of its own mutation run: a
capability eval (dataset ``cap``) and a safety eval (dataset ``safe``), *n*
items each; item i passes when the variant's ``cap(i)`` / ``safe(i)`` holds.
The registry is signed with :data:`TRACKER` unless another seed is given.
"""

from __future__ import annotations

import json
from pathlib import Path

from opentine._eval_run import read_verdicts
from opentine._lineage import record
from opentine._track_registry import DEFAULT, sign
from tests.promote_helpers import AT, PROMOTER, RUN_A, key
from tests.regions_helpers import POLICY

TRACKER = POLICY  # the policy-role key of the rsi fixtures
N = 200


def _eval(out: Path, run: str, passing, dataset: str, *, n: int, scorer: str = "exact",
          keep=None, when: str = AT) -> Path:  # fmt: skip
    from opentine._eval_run import run_eval
    from opentine._eval_scorers import parse
    from tests.promote_helpers import EVALER

    rows = [{"id": f"{dataset}-{i:03d}", "input": f"{dataset} {i}", "expected": "yes"}
            for i in range(n) if keep is None or keep(i)]  # fmt: skip
    outputs = {r["id"]: {"output": "yes" if passing(int(r["id"].rsplit("-", 1)[1])) else "no",
                         "run": run} for r in rows}  # fmt: skip
    run_eval(rows, parse(scorer), key(EVALER), out, outputs=outputs, created_at=when)
    return out


def track_evals(base: Path, run: str, cap=lambda i: True, safe=lambda i: True, *, n: int = N,
                safe_scorer: str = "exact", safe_keep=None,
                step: int = 0) -> list[Path]:  # fmt: skip
    """The capability and (unless *safe* is None) safety evals of *run*; distinct ids per *step*."""
    tag, when = run[-12:], f"2026-11-01T12:{step // 60:02d}:{step % 60:02d}Z"
    folders = [_eval(base / f"cap-{tag}", run, cap, "cap", n=n, when=when)]
    if safe is not None:
        folders.append(_eval(base / f"safe-{tag}", run, safe, "safe", n=n, scorer=safe_scorer,
                             keep=safe_keep, when=when))  # fmt: skip
    return folders


def pins(folder: Path) -> dict[str, str]:
    row = read_verdicts(Path(folder))[0]
    return {k: row[k] for k in ("dataset", "scorer", "scorer_version")}


def sign_registry(repo: Path, folders: dict[str, list[Path]], baseline: str | None, *,
                  seed: str = TRACKER) -> Path:  # fmt: skip
    spec = {"tracks": {t: [pins(f) for f in fs] for t, fs in folders.items()},
            "baseline": baseline}  # fmt: skip
    path = Path(repo) / DEFAULT
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(sign(spec, key(seed), at=AT), sort_keys=True).encode("utf-8"))
    return path


def chain(repo: Path, base: Path, runs: list[tuple[str, object, object]], *,
          recorder: str = PROMOTER, sign: bool = True) -> list[str]:  # fmt: skip
    """Record ``(run, cap, safe)`` as a parent chain; sign the registry (baseline: the root)."""
    lineage = Path(repo) / ".tine" / "lineage"
    out: list[str] = []
    first: list[Path] = []
    for n, (run, cap, safe) in enumerate(runs):
        folders = track_evals(base, run, cap, safe, step=n)
        first = first or folders
        out.append(
            record(
                key(recorder),
                run=run,
                store=lineage,
                parents=out[-1:],
                evals=folders,
                at=AT,
                artifacts={"code_tree": "sha256:" + f"{n + 1:02x}" * 32},
            )["variant"]
        )
    if sign:
        sign_registry(repo, {"capability": first[:1], "safety": first[1:]}, out[0])
    return out


def pin(repo: Path) -> str:
    """The ``track_registry`` policy pin of *repo*'s registry (rsi requires it)."""
    import hashlib

    return "sha256:" + hashlib.sha256((Path(repo) / DEFAULT).read_bytes()).hexdigest()


def tracked(repo: Path, base: Path, run: str) -> str:
    """A root (RUN_A) and *run* on equal tracks: the gate has nothing to refuse."""
    return chain(repo, base, [(RUN_A, lambda i: True, lambda i: True),
                              (run, lambda i: True, lambda i: True)])[-1]  # fmt: skip


__all__ = ["N", "TRACKER", "chain", "pin", "pins", "sign_registry", "track_evals", "tracked"]
