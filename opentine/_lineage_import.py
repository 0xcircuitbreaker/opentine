"""``tine lineage import --from NAME RUN_DIR``: an optimizer run as lineage (0.98, experimental).

The adapter (:mod:`opentine._optimizer_adapters`) reads the run directory into
the neutral shape; then, signed with one key:

* every candidate becomes a lineage variant record (``opentine.lineage.variant``)
  on RUN, whose artifact is the sha256 of the candidate's canonical content and
  whose parents are its parents' variants (identical content is one variant);
* the run's selection becomes one RSI-11 selection record
  (``opentine.lineage.selection``): every candidate accepted or rejected with the
  adapter's reason and stage, and proposals the framework kept no content for as
  ``rejects_segment`` (a Merkle root over their rows, and a count);
* an **attestation** on RUN under ``opentine.lineage.import`` binds the adapter,
  its pinned release, the source run, every state file's digest, each candidate's
  variant, parents and optimizer-reported scores, and the selection record. It is
  held under ``lineage-import:RUN``, a prefix ``tine repo hold release`` refuses.

Scores are what the optimizer reported, not signed evals: a promotion still
needs its own eval. The import refuses (``lineage.import-*`` codes, command-level):
the same state again under RUN is a no-op (``duplicate``); other state under a
RUN already imported is ``import-conflict``; the same state under another run
is ``import-duplicate``; when RUN has checkpoints, the directory must match the
newest one (``resume-check``), so an edited score or a swapped candidate is
refused, as is a directory of another run (``resume.wrong-run``).
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from opentine import _lineage_checkpoint as ckpt
from opentine._optimizer_adapters import checked, resolve, state_files

CONVENTION = "opentine.lineage.import"
HOLD = "lineage-import:"


class ImportRefused(ValueError):
    """An import refused with findings ``[{code, detail}]``."""

    def __init__(self, findings: list[dict[str, str]]) -> None:
        super().__init__("; ".join(f"{f['code']}: {f['detail']}" for f in findings))
        self.findings = findings


def _refuse(code: str, detail: str) -> ImportRefused:
    return ImportRefused([{"code": f"lineage.{code}", "detail": detail}])


def rejects_root(rows: list[Any]) -> dict[str, Any] | None:
    """``{root, count}`` over the unrecorded rejects (RFC 6962 leaves of their JCS)."""
    from opentine.kernel import canonical_json
    from opentine.repository._tlog import leaf_hash, merkle_root

    if not rows:
        return None
    leaves = [leaf_hash(canonical_json(r)) for r in rows]
    return {"root": merkle_root(leaves).hex(), "count": len(rows)}


def _variants(shape: dict[str, Any]) -> tuple[dict[str, str], dict[str, list[str]]]:
    """``({candidate id: variant}, {variant: parent variants})`` (first content wins)."""
    from opentine._lineage import variant_id

    of: dict[str, str] = {}
    parents: dict[str, list[str]] = {}
    for row in shape["candidates"]:
        digest = "sha256:" + hashlib.sha256(row["content"]).hexdigest()
        ident = variant_id({row["slot"]: digest})
        of[row["id"]] = ident
        if ident not in parents:
            ups = [of[p] for p in row["parents"] if of[p] != ident]
            parents[ident] = list(dict.fromkeys(ups))
    return of, parents


def _selection(shape: dict[str, Any], of: dict[str, str]) -> dict[str, Any]:
    verdicts: dict[str, dict[str, Any]] = {}
    for row in shape["candidates"]:
        ident, why = of[row["id"]], shape["rejected"].get(row["id"])
        if why is None or verdicts.get(ident, {}).get("verdict") == "accepted":
            verdicts[ident] = {"variant": ident, "verdict": "accepted", "stage": None,
                               "reason": ""}  # fmt: skip
        elif ident not in verdicts:
            verdicts[ident] = {"variant": ident, "verdict": "rejected",
                               "stage": shape["stage"]["name"], "reason": why}  # fmt: skip
    return {"candidates": list(verdicts.values()),
            "stages": [shape["stage"]] if shape["stage"] else [],
            "rejects_segment": rejects_root(shape["unrecorded_rejects"])}  # fmt: skip


def _prior(repo: Any, run: str, adapter: str, source: str, files: list) -> dict | None:
    """The import already recorded for exactly this state, or a refusal."""
    from opentine._containment_records import scan

    for row in scan(repo, (CONVENTION,)):
        claim = row["claim"] or {}
        if not row["signed"] or not isinstance(claim, dict):
            continue
        # the state decides, not the adapter that read it: dspy reads a gepa directory too
        same = (claim.get("source_run_id"), claim.get("files")) == (source, files)
        if claim.get("run") == run:
            if same:
                return row
            raise _refuse("import-conflict", f"{run} already holds import {row['oid']} of "
                          "other state; import a continued run under a new run")  # fmt: skip
        if same:
            raise _refuse("import-duplicate", f"this state is already imported as "
                          f"{claim.get('run')} ({row['oid']})")  # fmt: skip
    return None


def _gate(repo: Any, run: str, adapter: Any, source: str, files: list) -> list[dict[str, str]]:
    """With checkpoints on *run*: refuse unless the directory is the newest one."""
    rows = ckpt.records(repo, ckpt.CONVENTION, run)
    if not rows:
        return [{"code": "advisory:lineage.import-unchecked",
                 "detail": f"{run} has no checkpoint: the state is not checked against a "
                           "signed snapshot"}]  # fmt: skip
    head, found = ckpt.chain(rows)
    if head is not None:
        try:
            ckpt.refuse_optimizer(repo, head["signer"], "a checkpoint")
        except ckpt.CheckpointError as exc:
            found.append({"code": "resume.optimizer-signer", "detail": str(exc).split(": ", 1)[1]})
        found += ckpt.compare(head["claim"], adapter, source, files)
    if found:
        raise ImportRefused(found)
    return []


def run_import(repo_path: Path, key: Any, *, adapter_name: str, run_dir: Path, run: str,
               store: Path, loop: str | None = None,
               at: str | None = None) -> dict[str, Any]:  # fmt: skip
    """Import *run_dir* as lineage of *run*; ``{"ok", "import", "variants", ...}``."""
    from opentine import _lineage, _lineage_selection
    from opentine._containment_records import fingerprint, record

    repo = ckpt.open_repo(repo_path)
    ckpt.run_exists(repo, run)
    adapter = resolve(adapter_name)
    files = state_files(adapter, Path(run_dir))
    shape = checked(adapter.read(Path(run_dir)), adapter.name)
    source = shape["source_run_id"]
    who = fingerprint(key)
    try:
        ckpt.refuse_optimizer(repo, who, "an import")
    except ckpt.CheckpointError as exc:
        raise _refuse("optimizer-signer", str(exc).split(": ", 1)[1]) from exc
    advisories = _gate(repo, run, adapter, source, files)
    of, parents = _variants(shape)
    body = _selection(shape, of)
    segment = (body["rejects_segment"] or {}).get("count", 0)
    counts = {"variants": len(parents), "candidates": len(body["candidates"]) + segment,
              "rejected": segment + sum(c["verdict"] == "rejected" for c in body["candidates"]),
              "source_run_id": source, "advisories": advisories}  # fmt: skip
    prior = _prior(repo, run, adapter.name, source, files)
    if prior is not None:
        return {"ok": True, "duplicate": True, "import": prior["oid"],
                "selection": prior["claim"].get("selection"), **counts}  # fmt: skip
    slot = {of[r["id"]]: r for r in shape["candidates"]}
    for ident, ups in parents.items():
        row = slot[ident]
        if (Path(store) / "variants" / f"{ident[7:]}.json").is_file():
            continue  # already in the lineage (records are append-only): kept as it is
        digest = "sha256:" + hashlib.sha256(row["content"]).hexdigest()
        _lineage.record(key, run=run, artifacts={row["slot"]: digest}, store=store,
                        parents=ups, selector=f"{adapter.name}:{adapter.pinned}", loop=loop,
                        repo_path=Path(repo_path), at=at)  # fmt: skip
    chosen = _lineage_selection.record(
        key, run=run, body=body, store=store, generation=f"import:{source}",
        loop=loop, repo_path=Path(repo_path), at=at)  # fmt: skip
    claim = {"convention": CONVENTION, "adapter": adapter.name, "pinned": adapter.pinned,
             "experimental": True, "framework_version": shape["framework_version"],
             "source_run_id": source, "run": run, "files": files,
             "candidates": [{"id": r["id"], "variant": of[r["id"]],
                             "parents": [of[p] for p in r["parents"]], "scores": r["scores"]}
                            for r in shape["candidates"]],
             "selection": chosen["selection"],
             "unrecorded_rejects": len(shape["unrecorded_rejects"])}  # fmt: skip
    if shape["framework_version"] not in (None, adapter.pinned.split("==")[-1]):
        advisories.append({"code": "advisory:lineage.import-version",
                           "detail": f"saved by {shape['framework_version']}; the adapter is "
                                     f"written against {adapter.pinned}"})  # fmt: skip
    oid = record(repo, run, claim, key, HOLD + run)
    return {
        "ok": True,
        "duplicate": False,
        "import": oid,
        "selection": chosen["selection"],
        **counts,
    }


__all__ = ["CONVENTION", "HOLD", "ImportRefused", "rejects_root", "run_import"]
