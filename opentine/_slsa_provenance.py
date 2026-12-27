"""SLSA provenance v1 for a run or a lineage variant (0.95; docs/EXPORTS.md).

``tine export slsa`` (parsed by the internal ``exports slsa`` parser) signs an in-toto
Statement whose predicate is ``https://slsa.dev/provenance/v1``:

* ``subject``: the run artifact's integrity digest, or the variant id;
* ``buildDefinition.resolvedDependencies``: what the subject was built and
  judged from -- parent runs or variants, the mutation run, artifacts, every
  eval (by its ``verdicts.jsonl`` digest), the datasets those verdicts name, the
  grader, judge and scorer pins, a harness manifest and verified upstream pins;
* ``runDetails.builder.id``: the signing key, which must be a ``runner`` key in
  the owner-pinned trust bundle and never an ``optimizer`` key.

Nothing in the statement comes from a clock or the installed version: the same
inputs give the same bytes, so ``--verify`` recomputes it and compares. A
dependency is listed only after it verifies (a failing eval, an edited lineage
file and a substituted decision are refused, never exported).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from opentine._export_dsse import ExportError, open_envelope, same_statement, sha256_file
from opentine.intoto import STATEMENT_TYPE

PREDICATE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://opentine.dev/slsa/{kind}/v1"
BUILDER = "https://opentine.dev/builder/runner/"
_HEX = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"(?:run:)?sha256:([0-9a-f]{64})")


def builder_id(fpr: str) -> str:
    return BUILDER + fpr


def runner(store: Path | None, fpr: str) -> None:
    """Refuse unless *fpr* is a pinned ``runner`` key that is not an ``optimizer`` key."""
    from opentine._key_roles import OPTIMIZER, RUNNER, KeyRoleError
    from opentine._key_roles_pin import UNPINNED, resolve

    try:
        found = resolve(store)
    except KeyRoleError as exc:
        raise ExportError("slsa.builder-unpinned", f"key-role policy: {exc}") from exc
    if found["status"] != "pinned":
        raise ExportError("slsa.builder-unpinned", UNPINNED)
    roles = found["roles"] or {}
    if fpr in roles.get(OPTIMIZER, []):
        raise ExportError("slsa.builder-optimizer", f"{fpr} is an optimizer key: never a builder")
    if fpr not in roles.get(RUNNER, []):
        raise ExportError("slsa.builder-unpinned", f"{fpr} is not a pinned runner key")


def _dep(uri: str, name: str, digest: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"uri": uri, "name": name}
    if digest:
        out["digest"] = {"sha256": digest}
    return out


def _digest_of(ref: str) -> str | None:
    found = _DIGEST.fullmatch(ref)
    return found.group(1) if found else (ref if _HEX.fullmatch(ref) else None)


def _verdict_deps(rows: list[Any]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        out.append(_dep(f"dataset:{row['dataset']}", "dataset", _digest_of(row["dataset"])))
        out.append(_dep(f"grader:{row['scorer']}@{row['scorer_version']}", "grader"))
        if row.get("judge_run"):
            out.append(_dep(f"judge:{row['judge_run']}", "judge", _digest_of(row["judge_run"])))
    return out


def eval_deps(folder: str | Path, run: Any = None,
              trust: dict | None = None) -> list[dict[str, Any]]:  # fmt: skip
    """An eval folder's dependencies, after every verdict in it verifies, scores *run*
    (when given) and, with eval signers pinned (*trust*), is signed by an allowed one."""
    from opentine._eval_run import VERDICTS, read_verdicts, verify_eval
    from opentine._lineage_trust import untrusted

    folder = Path(folder)
    checked = verify_eval(folder)
    if not checked["ok"]:
        reasons = sorted({f["reason"] for f in checked["failures"]}) or ["no verdicts"]
        raise ExportError("slsa.eval-unverified", f"{folder.name}: {', '.join(reasons)}")
    rows = read_verdicts(folder)
    names = {run} if isinstance(run, str) else set(run or ())
    if names and any(row["run"] not in names for row in rows):
        raise ExportError("slsa.eval-mismatch", f"{folder.name} scores another run than "
                          f"{' / '.join(sorted(names))}")  # fmt: skip
    if why := untrusted({row["signer"] for row in rows}, trust):
        raise ExportError("slsa.eval-untrusted", f"{folder.name}: {why}")
    raw = (folder / VERDICTS).read_bytes()
    out = [_dep(f"eval:{checked['eval']}", "eval", hashlib.sha256(raw).hexdigest())]
    for pin in ("scorer.json", "judge.json"):
        if (folder / pin).is_file():
            out.append(_dep(f"grader-pin:{checked['eval']}/{pin}", "grader-pin",
                            sha256_file(folder / pin)))  # fmt: skip
    return out + _verdict_deps(rows)


def _sorted(deps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from opentine.kernel import canonical_json

    unique = {canonical_json(d): d for d in deps}
    return [unique[k] for k in sorted(unique)]


def statement(kind: str, subject: dict, external: dict, deps: list, fpr: str,
              invocation: str) -> dict[str, Any]:  # fmt: skip
    return {
        "_type": STATEMENT_TYPE,
        "subject": [subject],
        "predicateType": PREDICATE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE.format(kind=kind),
                "externalParameters": external,
                "internalParameters": {},
                "resolvedDependencies": _sorted(deps),
            },
            "runDetails": {"builder": {"id": builder_id(fpr)},
                           "metadata": {"invocationId": invocation}},
        },
    }  # fmt: skip


def extra_deps(evals: list, harness: str | None, pins: list, repo: Any, run: Any) -> list:
    from opentine._lineage_trust import load_trust
    from opentine._upstream_pin import pin_dependency

    trust = load_trust(repo.path if repo is not None else None)
    deps = [d for folder in evals for d in eval_deps(folder, run, trust)]
    if harness:
        deps.append(_dep(f"harness:{Path(harness).name}", "harness", sha256_file(harness)))
    return deps + [pin_dependency(p, repo) for p in pins]


def run_statement(path: str | Path, fpr: str, *, evals: list = (), harness: str | None = None,
                  pins: list = (), repo: Any = None) -> dict[str, Any]:  # fmt: skip
    from opentine._graph_serde import verify_integrity
    from opentine.core import Run

    integrity = verify_integrity(path)
    if not integrity.ok:
        raise ExportError("slsa.subject-invalid", f"run artifact fails integrity: "
                          f"{integrity.reason}")  # fmt: skip
    run = Run.load(path)
    meta = run.metadata if isinstance(run.metadata, dict) else {}
    # a verdict names the run it scored by id, file name or content digest
    own = {str(run.id), Path(path).name, Path(path).stem,
           "run:sha256:" + integrity.actual.rsplit(":", 1)[-1]}  # fmt: skip
    deps = extra_deps(list(evals), harness, list(pins), repo, own)
    parent = meta.get("forked_from")
    if isinstance(parent, str) and parent:
        deps.append(_dep(f"run:{parent}", "parent", _digest_of(parent)))
    subject = {"name": str(run.id), "digest": {"sha256": integrity.actual.rsplit(":", 1)[-1]}}
    return statement("run", subject, {"run": str(run.id)}, deps, fpr, str(run.id))


def variant_statement(variant: str, folder: str | Path, fpr: str, *, evals: list = (),
                      harness: str | None = None, pins: list = (),
                      repo: Any = None) -> dict[str, Any]:  # fmt: skip
    from opentine._slsa_variant import variant_inputs

    claim, rows = variant_inputs(variant, Path(folder), repo.path if repo is not None else None)
    deps = extra_deps(list(evals), harness, list(pins), repo, claim["mutation_run"])
    for kind, ref, detail in rows:
        if kind == "signer":
            continue  # who signed an eval is not a build input
        digest = detail if kind == "eval" else _digest_of(ref)
        deps.append(_dep(f"{kind}:{ref}", "grader" if kind == "judge" else kind, digest))
    for parent in claim["parents"]:
        deps.append(_dep(f"variant:{parent}", "parent", parent[7:]))
    external = {"variant": variant, "artifacts": claim["artifacts"],
                "mutation_run": claim["mutation_run"]}  # fmt: skip
    subject = {"name": variant, "digest": {"sha256": variant[7:]}}
    return statement("variant", subject, external, deps, fpr, claim["mutation_run"])


def verify(envelope: Any, store: Path | None, recompute: Any) -> dict[str, Any]:
    """Check a SLSA export: signature, signer = builder, pinned runner, recomputed bytes.

    *recompute* takes the signer's fingerprint and returns the statement the
    recorded inputs give now.
    """
    given, fpr = open_envelope(envelope, (PREDICATE,))
    try:
        builder = given["predicate"]["runDetails"]["builder"]["id"]
    except (KeyError, TypeError) as exc:
        raise ExportError("export.malformed", "the predicate names no builder") from exc
    if builder != builder_id(fpr):
        raise ExportError("slsa.builder-mismatch", "builder.id is not the signing key")
    runner(store, fpr)
    same_statement(given, recompute(fpr))
    return {"signer": fpr, "builder": builder, "subject": given["subject"][0],
            "dependencies": len(given["predicate"]["buildDefinition"]
                                ["resolvedDependencies"])}  # fmt: skip


__all__ = ["BUILDER", "PREDICATE", "builder_id", "eval_deps", "run_statement", "runner",
           "statement", "variant_statement", "verify"]  # fmt: skip
