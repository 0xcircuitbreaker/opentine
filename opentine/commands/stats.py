"""Cross-run aggregation over the legacy ``.tine_runs`` file index.

Scope, stated here and repeated verbatim in the help text and in ``--json``:
this mode reads the rebuildable index ``tine ls`` and ``tine search`` read, and
nothing else; over a v3 repository (``--repo``, or one in the cwd) the store is
counted instead, by :mod:`opentine.commands.stats_v3`. The ``scope`` field is what
tells a script that a small number is small because of
what was *counted*.

The rule that shapes everything below: :class:`~opentine._index_types.IndexEntry`
carries no token counts and no durations. Without ``--deep`` those keys are
**absent** from every object this module builds — never ``0``, never ``null``.
Not-collected has to be indistinguishable from nothing-said, never from
nothing-spent, because a zero here reads as "this run was free" and would be
summed with real costs by whatever consumes it. ``--deep`` opts into loading
each matched run (bounded by ``MAX_INDEX_RUNS``) and only then do the token and
duration keys exist at all.

Filters are the whole ``tine ls`` set, through the same ``_query_from_ls_args``
+ ``match_entry`` pair, so parity is structural rather than re-implemented.
``match_entry`` never matches an unreadable row, so the corrupt-artifact count
is reported *separately* instead of vanishing from the denominator.
"""

from __future__ import annotations

import argparse
from datetime import UTC, datetime

from opentine.commands.common import _runs_dir
from opentine.commands.errors import fail
from opentine.commands.json_flow import emit_stats
from opentine.commands.listing import _index
from opentine.commands.render import _query_from_ls_args
from opentine.commands.stats_facts import RunFacts, deep_totals, load_facts, total_known
from opentine.commands.stats_show import print_stats
from opentine.commands.stats_v3 import cmd_stats_repo, wants_repo
from opentine.index import MAX_INDEX_RUNS, IndexEntry, QueryError, match_entry

#: The ``--group-by`` choices, in the order the help lists them.
GROUP_BY_CHOICES = ("model", "status", "tag", "day", "format-version")
NONE_KEY = "(none)"
UNTAGGED = "(untagged)"
UNDATED = "(undated)"


def _histogram(values: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def aggregate(
    entries: list[IndexEntry],
    facts: dict[str, RunFacts] | None = None,
    shared: set[str] | None = None,
    *,
    deep: bool = False,
) -> dict:
    """One aggregate row over *entries*, from ``IndexEntry`` fields and loaded *facts*.

    *shared* names the runs that forks relate; a step they share costs once. Only
    *deep* (``--deep``) adds the token and duration keys.
    """
    facts, shared = facts or {}, shared or set()
    known = total_known(entries, facts, shared)
    count = len(entries)
    steps = sum(entry.steps for entry in entries)
    costs = [float(entry.cost) for entry in entries]
    times = [entry.created_at for entry in entries]
    row = {
        "runs": count,
        "steps_total": steps,
        "steps_mean": (steps / count) if count else 0.0,
        "cost_total": known.cost,
        "cost_mean": (sum(costs) / count) if count else 0.0,
        "cost_max": max(costs) if costs else 0.0,
        "models": sorted({entry.model or NONE_KEY for entry in entries}),
        "tags": _histogram([tag for entry in entries for tag in entry.tags]),
        "format_versions": _histogram([str(entry.format_version) for entry in entries]),
        "first_created_at": min(times) if times else None,
        "last_created_at": max(times) if times else None,
        **known.to_dict(),
    }
    return {**row, **deep_totals(entries, facts, shared)} if deep else row


def _day(entry: IndexEntry) -> str:
    try:
        return datetime.fromtimestamp(entry.created_at, UTC).strftime("%Y-%m-%d")
    except (OSError, OverflowError, ValueError):
        return UNDATED


def group_keys(entry: IndexEntry, group_by: str) -> list[str]:
    """Every group *entry* belongs to; a multi-tagged run counts under each tag."""
    if group_by == "model":
        return [entry.model or NONE_KEY]
    if group_by == "status":
        return [entry.status or NONE_KEY]
    if group_by == "format-version":
        return [str(entry.format_version)]
    if group_by == "day":
        return [_day(entry)]
    return sorted(set(entry.tags)) or [UNTAGGED]


def group_rows(
    entries: list[IndexEntry],
    group_by: str,
    facts: dict[str, RunFacts] | None,
    limit: int,
    shared: set[str] | None = None,
    *,
    deep: bool = False,
) -> list[dict]:
    """Aggregate per group, ordered cost desc then key asc so output diffs cleanly."""
    buckets: dict[str, list[IndexEntry]] = {}
    for entry in entries:
        for key in group_keys(entry, group_by):
            buckets.setdefault(key, []).append(entry)
    rows = [
        {"key": key, **aggregate(members, facts, shared, deep=deep)}
        for key, members in buckets.items()
    ]
    rows.sort(key=lambda row: (-row["cost_total"], row["key"]))
    return rows[:limit] if limit and limit > 0 else rows


def cmd_stats(args: argparse.Namespace) -> None:
    if wants_repo(args):
        return cmd_stats_repo(args)
    index = _index()
    try:
        query = _query_from_ls_args(args)
    except QueryError as exc:
        fail(f"Bad filter: {exc}", cause=exc)
    entries = list(index.entries.values())
    # match_entry never matches an unreadable row, so these are counted apart
    # rather than quietly dropped: "12 runs" with three corrupt files nearby is
    # a different fact from "12 runs".
    unreadable = sum(1 for entry in entries if entry.unreadable)
    matched = [entry for entry in entries if not entry.unreadable and match_entry(entry, query)]
    if len(matched) > MAX_INDEX_RUNS:
        fail(f"Cannot aggregate: more than {MAX_INDEX_RUNS} runs matched.")
    deep = bool(getattr(args, "deep", False))
    facts, shared, missing = load_facts(matched, _runs_dir(), deep=deep)
    failed = missing if deep else None
    totals = aggregate(matched, facts, shared, deep=deep)
    group_by = getattr(args, "group_by", None)
    groups = group_rows(matched, group_by, facts, args.limit, shared, deep=deep) if group_by else []
    if getattr(args, "json", False):
        emit_stats(
            totals=totals,
            groups=groups,
            group_by=group_by,
            deep=deep,
            unreadable=unreadable,
            deep_failed=failed,
        )
        return
    print_stats(totals, groups, group_by, unreadable, failed)
