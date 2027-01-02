"""``tine stats`` over a v3 repository: counted from the object store itself.

The legacy path aggregates the rebuildable ``.tine_runs`` index, which a v3
repository never writes, so a repository's runs used to be invisible (or
whatever stray legacy files sat beside it got reported as its numbers). This
mode walks every stored object once. The runs are those that count
(:mod:`opentine.repository._live_runs`): reachable, and not an earlier snapshot of
a run that is counted. A run's cost and step count are the sum over the events it
lists (the same totals ``load_run`` would rebuild); ``cost_total`` adds a step that
several runs share (a fork and its parent) once. ``bytes`` are canonical object
bytes, the same figure ``tine du`` reports as ``raw_bytes``.

An object that will not decode is counted under ``unreadable`` and excluded
from every other number, mirroring the legacy mode's corrupt-row rule.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from opentine._cost_known import StepFact, step_facts, summarize
from opentine.commands.common import BRAND, BRAND_DIM, _terminal, console
from opentine.commands.errors import fail
from opentine.commands.json import emit
from opentine.commands.stats_show import row_cost

STATS_REPO_SCOPE = "v3-repository"
STATS_REPO_NOTE = (
    "scope: every reachable run, without superseded snapshots; the total cost counts a step "
    "that runs share once; store figures cover every stored object"
)
REPO_GROUP_BY = ("model", "status", "day")
_LEGACY_ONLY = ("tag", "model", "status", "cost_min", "cost_max", "since", "until", "grep")


def wants_repo(args: argparse.Namespace) -> bool:
    """``--repo`` given, the cwd holds a repository, or ``--ai-share`` (git) was asked."""
    if getattr(args, "ai_share", False):
        return True
    if getattr(args, "repo", None):
        return True
    return (Path(".tine") / "config.json").is_file()


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _day(created_at: float | None) -> str:
    try:
        return datetime.fromtimestamp(float(created_at), UTC).strftime("%Y-%m-%d")
    except (TypeError, OSError, OverflowError, ValueError):
        return "(undated)"


def _harness(repo, payload: dict[str, Any]) -> bool:
    """Whether ``tine run --harness`` recorded this run (:func:`harness_run`)."""
    manifests = payload.get("manifests")
    oid = manifests.get("run") if isinstance(manifests, dict) else None
    try:
        manifest = json.loads(repo.get(oid).body) if isinstance(oid, str) else None
    except Exception:
        return False
    return isinstance(manifest, dict) and manifest.get("kind") == "external-harness"


def _facts(
    listed: list[str], events: dict[str, dict[str, Any]], costs: dict[str, float], harness: bool
) -> list[StepFact]:
    steps = [
        SimpleNamespace(
            id=oid,
            kind=str(events[oid].get("kind") or "model"),
            provider=events[oid].get("provider"),
            model=events[oid].get("model"),
            usage=_mapping(events[oid].get("usage")),
            billing=_mapping(events[oid].get("billing")),
            cost=costs[oid],
        )
        for oid in listed
        if oid in costs
    ]
    facts = step_facts(steps, harness=harness)
    return [
        fact._replace(cost=Decimal(str(step.cost))) for step, fact in zip(steps, facts, strict=True)
    ]


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def collect(repo) -> dict[str, Any]:
    """Ground facts for every object: per-run rows plus store-wide counts."""
    from opentine.repository._du import object_sizes
    from opentine.repository._live_runs import live_runs

    counted = set(live_runs(repo))
    sizes = object_sizes(repo)
    events: dict[str, dict[str, Any]] = {}
    run_payloads: dict[str, dict[str, Any]] = {}
    unreadable = 0
    for oid in sorted(sizes):
        kind = oid.split(":", 1)[0]
        if kind not in ("run", "event"):
            continue
        try:
            payload = repo.get(oid).payload()
        except Exception:
            unreadable += 1
            continue
        (run_payloads if kind == "run" else events)[oid] = payload
    runs = []
    for oid, payload in run_payloads.items():
        if oid not in counted:
            continue
        listed = [item for item in payload.get("events") or [] if isinstance(item, str)]
        costs = {i: _number(events[i].get("cost")) for i in listed if i in events}
        runs.append(
            {
                "run": oid,
                "model": str(payload.get("model") or "(none)"),
                "status": str(payload.get("status") or "(none)"),
                "created_at": payload.get("created_at"),
                "events": len(listed),
                "cost": sum(costs[item] for item in listed if item in costs),
                "facts": _facts(listed, events, costs, _harness(repo, payload)),
            }
        )
    blobs = [oid for oid in sizes if oid.startswith("blob:")]
    return {
        "runs": runs,
        "objects": len(sizes),
        "events": len(events),
        "blobs": len(blobs),
        "blob_bytes": sum(sizes[oid][0] for oid in blobs),
        "bytes": sum(value[0] for value in sizes.values()),
        "stored_bytes": sum(value[1] for value in sizes.values()),
        "unreadable": unreadable,
    }


def aggregate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    count = len(runs)
    costs = [row["cost"] for row in runs]
    known = summarize(fact for row in runs for fact in row["facts"])
    steps = sum(row["events"] for row in runs)
    times = [float(row["created_at"]) for row in runs if row["created_at"] is not None]
    return {
        "runs": count,
        "steps_total": steps,
        "steps_mean": (steps / count) if count else 0.0,
        "cost_total": known.cost,
        "cost_mean": (sum(costs) / count) if count else 0.0,
        "cost_max": max(costs) if costs else 0.0,
        "models": sorted({row["model"] for row in runs}),
        "statuses": sorted({row["status"] for row in runs}),
        "first_created_at": min(times) if times else None,
        "last_created_at": max(times) if times else None,
        **known.to_dict(),
    }


def _groups(runs: list[dict[str, Any]], group_by: str, limit: int) -> list[dict[str, Any]]:
    buckets: dict[str, list[dict[str, Any]]] = {}
    for row in runs:
        key = _day(row["created_at"]) if group_by == "day" else row[group_by]
        buckets.setdefault(key, []).append(row)
    rows = [{"key": key, **aggregate(members)} for key, members in buckets.items()]
    rows.sort(key=lambda row: (-row["cost_total"], row["key"]))
    return rows[:limit] if limit and limit > 0 else rows


def _refuse(message: str) -> None:
    fail(f"{message}")


def cmd_stats_repo(args: argparse.Namespace) -> None:
    if getattr(args, "ai_share", False):
        from opentine.commands.attribute import cmd_ai_share

        return cmd_ai_share(args)
    from opentine.repository import Repo

    used = [name for name in _LEGACY_ONLY if getattr(args, name, None)]
    if used or getattr(args, "deep", False):
        flags = ", ".join("--" + name.replace("_", "-") for name in used or ["deep"])
        _refuse(f"{flags}: legacy-index only; not supported over a v3 repository yet")
    group_by = getattr(args, "group_by", None)
    if group_by and group_by not in REPO_GROUP_BY:
        _refuse(f"--group-by over a v3 repository must be one of {', '.join(REPO_GROUP_BY)}")
    try:
        facts = collect(Repo.open(getattr(args, "repo", None) or "."))
    except (OSError, ValueError) as exc:  # KernelError is a ValueError
        _refuse(str(exc))
    totals = aggregate(facts["runs"])
    store = {key: value for key, value in facts.items() if key != "runs"}
    groups = _groups(facts["runs"], group_by, args.limit) if group_by else []
    if getattr(args, "json", False):
        emit(
            {
                "command": "stats",
                "scope": STATS_REPO_SCOPE,
                "scope_note": STATS_REPO_NOTE,
                "deep": False,
                "group_by": group_by,
                "unreadable": facts["unreadable"],
                "store": store,
                "totals": totals,
                "groups": groups,
            }
        )
        return
    console.print(
        f"[{BRAND}]# Stats[/] {totals['runs']} run(s)  events={store['events']}  "
        f"blobs={store['blobs']}  objects={store['objects']}  bytes={store['bytes']}  "
        f"cost={row_cost(totals)}"
    )
    console.print(f"  models: {_terminal(', '.join(totals['models'])) or '-'}")
    if store["unreadable"]:
        console.print(f"  [red]unreadable:[/] {store['unreadable']} object(s), excluded")
    for row in groups:
        console.print(f"  {_terminal(row['key'])}  {row['runs']} run(s)  {row_cost(row)}")
    console.print(f"[{BRAND_DIM}]{STATS_REPO_NOTE}[/]")
