"""The ``gepa`` adapter (0.98, experimental; written against gepa 0.1.4).

GEPA saves its run directory with ``GEPAState.save``: the full state as a pickle
(``gepa_state.bin``) beside two JSON files, ``candidates.json`` (the candidate
pool, one ``{component: text}`` map per program index) and ``run_log.json``
(one trace entry per iteration). The pickle is **never loaded**: unpickling runs
code. It is still covered, byte for byte, by a signed checkpoint, so
``tine lineage resume-check`` refuses an altered pickle before GEPA reloads it.

The importer reads the two JSON files only (docs/OPTIMIZER-ADAPTERS.md lists
the fields it assumes, read from the 0.1.4 source; the test fixtures are
hand-made in that layout):

* a trace entry with ``new_program_idx`` (or ``new_program_indices``) added that
  program to the pool; its parent is ``selected_program_candidate``, or the two
  ``merged_entities`` of a merge;
* a trace entry naming no new program is a proposal GEPA did not accept and kept
  no text for: it is an unrecorded reject (a count and a Merkle root);
* scores are the subsample sums the trace carries, as decimal strings.

The run is named by its seed: ``seed:`` and the sha256 of program 0.
"""

from __future__ import annotations

import hashlib
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

from opentine._optimizer_adapters import Adapter, AdapterError, decimal, exact, read_json
from opentine.kernel import canonical_json

PINNED = "gepa==0.1.4"
STATE_GLOBS = ("gepa_state.bin", "candidates.json", "run_log.json")
STAGE = {"name": "subsample", "metric": "subsample_score_gain", "comparator": ">",
         "threshold": "0"}  # fmt: skip


def _pool(raw: Any) -> list[dict[str, str]]:
    if not (isinstance(raw, list) and raw and all(
            isinstance(c, dict) and c and all(isinstance(k, str) and isinstance(v, str)
                                              for k, v in c.items()) for c in raw)):  # fmt: skip
        raise AdapterError("candidates.json is a non-empty list of {component: text} maps")
    return raw


def _sum(values: Any, what: str) -> str | None:
    if values is None:
        return None
    if not isinstance(values, list):
        raise AdapterError(f"{what} is not a list of scores")
    with localcontext(exact()):
        return str(sum((Decimal(decimal(v, what)) for v in values), Decimal(0)))


def _index(value: Any, below: int, what: str) -> int:
    if type(value) is not int or not 0 <= value < below:
        raise AdapterError(f"{what} {value!r} names no earlier program")
    return value


def _entry(entry: Any, size: int) -> tuple[list[int], list[int], dict[str, str]]:
    """``(new program indices, parent indices, scores)`` of one trace entry."""
    if not isinstance(entry, dict):
        raise AdapterError("a run_log.json entry is an object")
    new = entry.get("new_program_indices")
    if new is None:
        new = [entry["new_program_idx"]] if "new_program_idx" in entry else []
    if not isinstance(new, list):
        raise AdapterError("new_program_indices is a list")
    new = [_index(k, size, "new program") for k in new]
    low = min(new) if new else size
    if entry.get("merged"):
        both = entry.get("merged_entities")
        if not (isinstance(both, list) and len(both) == 3):
            raise AdapterError("merged_entities is [id1, id2, ancestor]")
        parents = [_index(p, low, "merge parent") for p in both[:2]]
        after = _sum(entry.get("new_program_subsample_scores"), "new_program_subsample_scores")
        before = None
    else:
        picked = entry.get("selected_program_candidate")
        parents = [] if picked is None else [_index(picked, low, "selected_program_candidate")]
        after = _sum(entry.get("new_subsample_scores"), "new_subsample_scores")
        before = _sum(entry.get("subsample_scores"), "subsample_scores")
    scores = {} if after is None else {"subsample_score": after}
    if before is not None:
        scores["parent_subsample_score"] = before
        if after is not None:
            with localcontext(exact()):
                scores["subsample_score_gain"] = str(Decimal(after) - Decimal(before))
    return new, list(dict.fromkeys(parents)), scores


def from_files(root: Path) -> dict[str, Any]:
    root = Path(root)
    if not (root / "candidates.json").is_file():
        pickle = " (gepa_state.bin is a pickle and is never loaded)"
        hint = pickle if (root / "gepa_state.bin").is_file() else ""
        raise AdapterError(f"no candidates.json in {root.as_posix()}{hint}")
    pool = _pool(read_json(root / "candidates.json"))
    trace = read_json(root / "run_log.json") if (root / "run_log.json").is_file() else []
    if not isinstance(trace, list):
        raise AdapterError("run_log.json is a list of trace entries")
    parents: dict[int, list[int]] = {0: []}
    scores: dict[int, dict[str, str]] = {0: {}}
    unrecorded = []
    for entry in trace:
        new, ups, found = _entry(entry, len(pool))
        if not new:
            unrecorded.append({"i": entry.get("i") if type(entry.get("i")) is int else None,
                               "parents": ups, "scores": found})  # fmt: skip
        for k in new:
            if k in parents:
                raise AdapterError(f"program {k} is added by two run_log.json entries")
            parents[k], scores[k] = ups, found
    missing = [k for k in range(len(pool)) if k not in parents]
    if missing:
        raise AdapterError(f"program {missing[0]} has no run_log.json entry: the log is "
                           "incomplete")  # fmt: skip
    rows = [{"id": str(k), "slot": "prompt", "content": canonical_json(pool[k]),
             "parents": [str(p) for p in parents[k]], "scores": scores[k]}
            for k in range(len(pool))]  # fmt: skip
    seed = hashlib.sha256(rows[0]["content"]).hexdigest()
    return {"source_run_id": f"seed:{seed}", "framework_version": None, "candidates": rows,
            "rejected": {}, "stage": STAGE if trace else None,
            "unrecorded_rejects": unrecorded}  # fmt: skip


ADAPTER = Adapter("gepa", PINNED, STATE_GLOBS, from_files)

__all__ = ["ADAPTER", "PINNED", "STATE_GLOBS", "from_files"]
