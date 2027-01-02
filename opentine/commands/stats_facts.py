"""The facts ``tine stats`` has to read from the runs themselves.

The index holds one cost per run. A fork repeats the steps it kept from its source, so
adding the two counts those steps twice. Runs that are related by a fork are loaded here
and their shared steps counted once; ``--deep`` loads every run, for tokens and time.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple

from opentine._cost_known import Known, StepFact, all_tokens, run_facts, run_left_out, summarize
from opentine.core import Run
from opentine.index import IndexEntry
from opentine.trace._import_notes import LeftOut


class RunFacts(NamedTuple):
    steps: list[StepFact]
    #: Per step: input, output, all input, all output and all tokens, and seconds.
    meters: list[tuple[int, int, int, int, int, float]]
    left_out: list[LeftOut]


def _meters(step: Any) -> tuple[int, int, int, int, int, float]:
    text_in = text_out = 0
    if step.v3_kind != "subagent":  # as ``Run.cost_breakdown`` counts
        for name in ("input", "cache_read", "cache_write_5m", "cache_write_1h"):
            text_in += int(step.usage.get(name, 0))
        text_out = int(step.usage.get("output", 0)) + int(step.usage.get("reasoning", 0))
    return (text_in, text_out, *all_tokens(step), float(step.duration))


def related(entries: Iterable[IndexEntry]) -> set[str]:
    """Files of the entries that share a fork ancestor with another entry."""
    root: dict[str, str] = {}

    def find(name: str) -> str:
        while root.setdefault(name, name) != name:
            name = root[name]
        return name

    rows = list(entries)
    for entry in rows:
        if entry.forked_from:
            root[find(entry.run_id)] = find(entry.forked_from)
    families: dict[str, list[str]] = {}
    for entry in rows:
        families.setdefault(find(entry.run_id), []).append(entry.file)
    return {file for files in families.values() if len(files) > 1 for file in files}


def load_facts(
    entries: list[IndexEntry], runs_dir: Path, *, deep: bool
) -> tuple[dict[str, RunFacts], set[str], int]:
    """``(facts by file, files that share steps, runs that would not load)``.

    Without *deep* only related runs are loaded. One that will not load keeps the cost
    the index holds, and is reported under ``--deep`` rather than counted as free.
    """
    shared = related(entries)
    loaded: dict[str, RunFacts] = {}
    failed = 0
    for entry in entries:
        if not deep and entry.file not in shared:
            continue
        try:
            run = Run.load(runs_dir / entry.file)
            loaded[entry.file] = RunFacts(
                run_facts(run), [_meters(step) for step in run.steps], run_left_out(run)
            )
        except Exception:
            failed += 1
    return loaded, shared & set(loaded), failed


def entry_known(entry: IndexEntry) -> Known:
    return Known(
        float(entry.cost),
        entry.calls,
        entry.unknown_calls,
        entry.partial_calls,
        entry.past_promise_calls,
    )


def total_known(
    entries: Iterable[IndexEntry], facts: dict[str, RunFacts], shared: set[str]
) -> Known:
    """The cost of *entries* together, a step that forks share counted once."""
    parts = [entry_known(entry) for entry in entries if entry.file not in shared]
    loaded = [facts[entry.file] for entry in entries if entry.file in shared]
    parts.append(
        summarize(
            (step for run in loaded for step in run.steps),
            [note for run in loaded for note in run.left_out],
        )
    )
    return Known(
        sum(part.cost for part in parts),
        sum(part.calls for part in parts),
        sum(part.unknown for part in parts),
        sum(part.partial for part in parts),
        sum(part.late for part in parts),
    )


def deep_totals(
    entries: Iterable[IndexEntry], facts: dict[str, RunFacts], shared: set[str]
) -> dict[str, Any]:
    once: dict[tuple[str, str], tuple[int, int, int, int, int, float]] = {}
    seconds: list[float] = []
    for entry in entries:
        if entry.file not in facts:
            continue
        steps, meters, _ = facts[entry.file]
        scope = "" if entry.file in shared else entry.file
        once.update({(scope, step.key): meter for step, meter in zip(steps, meters, strict=True)})
        seconds.append(sum(meter[5] for meter in meters))
    sums = [sum(meter[index] for meter in once.values()) for index in range(6)]
    return {
        "input_tokens": sums[0],
        "output_tokens": sums[1],
        "total_tokens": sums[0] + sums[1],
        "all_input_tokens": sums[2],
        "all_output_tokens": sums[3],
        "all_total_tokens": sums[4],
        "duration_total": float(sums[5]),
        "duration_mean": (sum(seconds) / len(seconds)) if seconds else 0.0,
    }


__all__ = ["RunFacts", "deep_totals", "entry_known", "load_facts", "related", "total_known"]
