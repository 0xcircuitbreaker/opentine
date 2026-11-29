"""The ``dspy`` adapter (0.98, experimental; written against dspy 3.5.0).

Two DSPy run-directory layouts are read (docs/OPTIMIZER-ADAPTERS.md):

* ``dspy.GEPA(log_dir=DIR)`` hands DIR to GEPA as its run directory, so a
  directory holding ``candidates.json`` is read by the ``gepa`` adapter
  (:mod:`opentine._optimizer_gepa`) and recorded as a DSPy import.
* ``MIPROv2(log_dir=DIR)`` saves every evaluated program with ``Module.save``
  as ``DIR/evaluated_programs/program_N.json`` (``program_-1.json`` is the
  unoptimized program). DSPy keeps the trial scores in memory only
  (``compiled.trial_logs``), so this layout also needs ``DIR/trial_logs.json``:
  that dict written as JSON with its ``*_program`` objects dropped (the path
  and score fields kept). That file is a convention of this adapter, assumed
  from the fixtures, not a DSPy format.

Every MIPROv2 trial program is a child of the unoptimized program (trial 1).
The fully evaluated program with the highest ``full_eval_score`` (the earliest
on a tie) is accepted; every other is rejected with its score. The run is
named by its seed: ``seed:`` and the sha256 of the unoptimized program.
"""

from __future__ import annotations

import hashlib
import re
from decimal import Decimal
from pathlib import Path
from typing import Any

from opentine._optimizer_adapters import Adapter, AdapterError, decimal, read_json
from opentine.kernel import canonical_json

PINNED = "dspy==3.5.0"
STATE_GLOBS = ("trial_logs.json", "evaluated_programs/*.json", "gepa_state.bin",
               "candidates.json", "run_log.json")  # fmt: skip
_PROGRAM = re.compile(r"program_-?[0-9]{1,9}(_[A-Za-z0-9_-]{1,64})?\.json")


def _program(root: Path, logged: Any, trial: str) -> tuple[bytes, str | None]:
    """``(canonical program state, dspy version)`` of the file a trial names."""
    if not isinstance(logged, str):
        raise AdapterError(f"trial {trial} names no program file")
    name = logged.replace("\\", "/").rsplit("/", 1)[-1]  # the log holds the host's path
    if not _PROGRAM.fullmatch(name):
        raise AdapterError(f"trial {trial} names {name!r}, not an evaluated_programs file")
    state = read_json(root / "evaluated_programs" / name)
    if not isinstance(state, dict):
        raise AdapterError(f"{name} is not a saved DSPy program")
    meta = state.get("metadata")
    versions = meta.get("dependency_versions") if isinstance(meta, dict) else None
    version = versions.get("dspy") if isinstance(versions, dict) else None
    body = {k: v for k, v in state.items() if k != "metadata"}
    return canonical_json(body), version if isinstance(version, str) else None


def _trials(raw: Any) -> list[tuple[str, dict[str, Any]]]:
    if not (isinstance(raw, dict) and raw):
        raise AdapterError("trial_logs.json is a non-empty {trial: entry} object")
    rows = []
    for key, entry in raw.items():
        if not (isinstance(key, str) and re.fullmatch(r"[0-9]{1,9}", key)):
            raise AdapterError(f"trial key {key!r} is not a trial number")
        if not isinstance(entry, dict):
            raise AdapterError(f"trial {key} is not an object")
        rows.append((key, entry))
    rows.sort(key=lambda r: int(r[0]))
    if rows[0][0] != "1":
        raise AdapterError("trial 1 (the unoptimized program) is missing")
    return rows


def _mipro(root: Path) -> dict[str, Any]:
    rows, version = [], None
    for trial, entry in _trials(read_json(root / "trial_logs.json")):
        logged = entry.get("full_eval_program_path", entry.get("mb_program_path"))
        content, found = _program(root, logged, trial)
        version = version or found
        scores = {
            name: decimal(entry[name], f"trial {trial} {name}")
            for name in ("full_eval_score", "mb_score")
            if entry.get(name) is not None
        }
        rows.append({"id": trial, "slot": "prompt", "content": content,
                     "parents": [] if trial == "1" else ["1"], "scores": scores})  # fmt: skip
    full = [r for r in rows if "full_eval_score" in r["scores"]]
    if not full:
        raise AdapterError("no trial has a full_eval_score: nothing was selected")
    best = max(full, key=lambda r: (Decimal(r["scores"]["full_eval_score"]), -int(r["id"])))
    top = best["scores"]["full_eval_score"]
    rejected = {}
    for row in rows:
        if row is best:
            continue
        if "full_eval_score" in row["scores"]:
            rejected[row["id"]] = (f"full_eval_score {row['scores']['full_eval_score']} below "
                                   f"trial {best['id']}'s {top}")  # fmt: skip
        else:
            rejected[row["id"]] = "minibatch only: never fully evaluated"
    seed = hashlib.sha256(rows[0]["content"]).hexdigest()
    stage = {"name": "full_eval", "metric": "full_eval_score", "comparator": ">=",
             "threshold": top}  # fmt: skip
    return {"source_run_id": f"seed:{seed}", "framework_version": version, "candidates": rows,
            "rejected": rejected, "stage": stage, "unrecorded_rejects": []}  # fmt: skip


def from_files(root: Path) -> dict[str, Any]:
    root = Path(root)
    if (root / "candidates.json").is_file():
        from opentine._optimizer_gepa import from_files as gepa

        return gepa(root)
    if not (root / "trial_logs.json").is_file():
        raise AdapterError(f"{root.as_posix()} holds neither candidates.json (dspy.GEPA) nor "
                           "trial_logs.json (MIPROv2)")  # fmt: skip
    return _mipro(root)


ADAPTER = Adapter("dspy", PINNED, STATE_GLOBS, from_files)

__all__ = ["ADAPTER", "PINNED", "STATE_GLOBS", "from_files"]
