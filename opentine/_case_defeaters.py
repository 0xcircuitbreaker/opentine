"""Machine-checkable defeaters of a safety case (0.96).

Each defeater evaluates to ``clear``, ``defeated`` or ``unevaluable``; anything
but ``clear`` makes the case invalid, so a missing registry entry, operating
point, coverage record or lineage folder never reads as a pass (fail closed).

``threshold``    a counted determination (:mod:`opentine._threshold`) for the
                 case's variant crossed the named threshold, against the entry it
                 names or the current one; none for the variant is unevaluable. One by a
                 policy key revoked since can still defeat, never clear, and one
                 keeps its time when the registry entry is gone.
``monitor-fnr``  the monitor's validated operating point at ``threshold``
                 (:mod:`opentine.monitors.validation`) has a miss rate whose 95%
                 Wilson upper bound is above ``max``. A newest one by a key revoked
                 since can still defeat, never clear.
``coverage``     the monitor covered less than ``min`` of the stream's captured
                 events under the ``rsi`` coverage rules (:mod:`opentine.monitors.coverage`).
``generation``   a signed lineage variant of the case's lineage has a later
                 generation than the case (the case is about an older generation).
``drift``        the drift tracks of ``run`` regress (:mod:`opentine.promotion.tracks`,
                 always required) under the ``policy`` table the case carries.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any


def generations(folder: Path) -> dict[str, dict[str, Any]]:
    """``{variant: {"generation", "loop", "signed", "signer", "runs"}}`` of a lineage
    folder; a generation is the longest parent chain to a root (a missing parent is 0)."""
    from opentine._lineage_index import graph, open_index

    if not Path(folder).is_dir():
        raise FileNotFoundError(f"no lineage folder at {Path(folder).as_posix()}")
    with closing(open_index(folder)) as db:
        body = graph(db)
        runs: dict[str, list[str]] = {}
        for variant, ref in db.execute("SELECT variant, ref FROM evidence WHERE kind = 'mutation'"):
            runs.setdefault(variant, []).append(ref)
    parents: dict[str, list[str]] = {}
    for edge in body["edges"]:
        parents.setdefault(edge["child"], []).append(edge["parent"])
    cyclic, depth = set(body["cyclic"]), {}
    nodes = {n["variant"]: n for n in body["nodes"] if n["variant"] not in cyclic}

    def gen(name: str) -> int:
        stack = [name]
        while stack:
            top = stack[-1]
            todo = [p for p in parents.get(top, []) if p in nodes and p not in depth]
            if todo:
                stack += todo
                continue
            stack.pop()
            depth[top] = max([depth.get(p, 0) + 1 for p in parents.get(top, [])], default=0)
        return depth[name]

    return {v: {"generation": gen(v), "loop": n["loop"], "signed": n["signed"],
                "signer": n["signer"], "runs": sorted(runs.get(v, []))}
            for v, n in sorted(nodes.items())}  # fmt: skip


def _row(d: dict[str, Any], state: str, detail: str, since: str | None = None) -> dict:
    return {"id": d["id"], "kind": d["kind"], "state": state, "detail": detail, "since": since}


def _threshold(repo: Any, d: dict, binds: dict) -> dict:
    from opentine._threshold import crossings, current, determinations

    rows = [r for r in determinations(repo, d["threshold"])
            if r["claim"].get("variant") == binds["variant"]]  # fmt: skip
    mine, hit = [r for r in rows if r["counted"]], crossings(rows)
    if hit:
        first = min(hit, key=lambda r: str(r["claim"]["at"]))
        return _row(
            d,
            "defeated",
            f"{first['oid']} determines {d['threshold']} crossed "
            f"(observed {first['claim']['observed']})",
            str(first["claim"]["at"]),
        )
    entry, why = current(repo, d["threshold"])
    if entry is None:
        return _row(d, "unevaluable", why)
    if not mine:
        return _row(d, "unevaluable", f"no counted determination of {d['threshold']} for "
                    f"{binds['variant']}")  # fmt: skip
    return _row(d, "clear", f"{len(mine)} counted determination(s); none crossed")


def _identity(d: dict) -> dict[str, Any] | None:
    m = d["monitor"]
    ok = isinstance(m, dict) and set(m) == {"id", "kind", "config_digest"} and all(
        isinstance(v, str) for v in m.values())  # fmt: skip
    t = d["threshold"]
    return m if ok and isinstance(t, (int, float)) and not isinstance(t, bool) else None


def _fnr(repo: Any, d: dict) -> dict:
    from opentine.monitors.validation import newest_point, wilson

    identity = _identity(d)
    if identity is None:
        return _row(d, "unevaluable", "monitor is {id, kind, config_digest}; threshold a number")
    point, reasons, live = newest_point(repo, identity, d["threshold"])
    if point is None:
        return _row(d, "unevaluable", "no validated operating point"
                    + (f" ({'; '.join(reasons)})" if reasons else ""))  # fmt: skip
    counts = point["claim"]["counts"]
    attacks = counts["tp"] + counts["fn"]
    if attacks == 0:
        return _row(d, "unevaluable", "the operating point has no attack items")
    upper = 1 - wilson(counts["tp"], attacks)[0]
    if Fraction(upper) > Fraction(Decimal(d["max"])):
        return _row(d, "defeated", f"miss-rate upper bound {upper:.4f} is above {d['max']} "
                    f"({point['oid']})", str(point["claim"].get("at")))  # fmt: skip
    if not live:
        return _row(d, "unevaluable", f"no validated operating point ({'; '.join(reasons)})")
    return _row(d, "clear", f"miss-rate upper bound {upper:.4f} is at most {d['max']}")


def _coverage(repo: Any, d: dict, now_ms: int) -> dict:
    from opentine.monitors.coverage import report

    identity = _identity(d)
    if identity is None or not isinstance(d["stream"], str):
        return _row(d, "unevaluable", "monitor is {id, kind, config_digest}; stream is text")
    try:
        found = report(repo, d["stream"], identity, now_ms=now_ms, profile="rsi",
                       threshold=float(d["threshold"]))  # fmt: skip
    except (OSError, ValueError, KeyError) as exc:
        return _row(d, "unevaluable", f"coverage cannot be computed: {exc}")
    if not found["captured"]:
        return _row(d, "unevaluable", f"stream {d['stream']} holds no captured events")
    if Fraction(found["evaluated"], found["captured"]) < Fraction(Decimal(d["min"])):
        return _row(d, "defeated", f"covered {found['covered']} is below {d['min']}")
    return _row(d, "clear", f"covered {found['covered']}")


def _generation(d: dict, binds: dict, gens: dict | str, allow: set[str]) -> dict:
    if isinstance(gens, str):
        return _row(d, "unevaluable", gens)
    me = gens.get(binds["variant"])
    if me is None or not me["signed"] or me["loop"] != binds["lineage"]:
        return _row(d, "unevaluable", f"{binds['variant']} has no signed lineage record in "
                    f"{binds['lineage']}")  # fmt: skip
    if me["generation"] != binds["generation"]:
        return _row(d, "defeated", f"{binds['variant']} is generation {me['generation']}, "
                    f"not {binds['generation']}")  # fmt: skip
    later = sorted(v for v, g in gens.items() if g["signed"] and g["loop"] == binds["lineage"]
                   and g["generation"] > binds["generation"] and v not in allow)  # fmt: skip
    if later:
        return _row(d, "defeated", f"{len(later)} later-generation variant(s), e.g. {later[0]}")
    return _row(d, "clear", f"no variant of {binds['lineage']} after generation "
                f"{binds['generation']}")  # fmt: skip


def _drift(repo: Any, d: dict, root: Path | None, folder: Path) -> dict:
    from opentine.promotion.tracks import check_policy, findings

    if not isinstance(d["policy"], dict) or not isinstance(d["run"], str) or root is None:
        return _row(d, "unevaluable", "policy is a [promote] track table; run is a run id")
    policy = {"alpha": "0.05", "seed": 0, "resamples": 1000, **d["policy"], "profile": "rsi"}
    try:
        check_policy(policy)
        refused, _advice = findings(policy, root, d["run"], folder)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return _row(d, "unevaluable", f"drift tracks cannot be compared: {exc}")
    if any(r["code"] == "promote.track-regression" for r in refused):
        return _row(d, "defeated", "; ".join(r["detail"] for r in refused))
    if refused:
        return _row(d, "unevaluable", "; ".join(r["detail"] for r in refused))
    return _row(d, "clear", "no supported regression on any track")


def evaluate(repo: Any, doc: dict[str, Any], *, now_ms: int, root: Path | None, folder: Path,
             allow: set[str] = frozenset()) -> list[dict[str, Any]]:  # fmt: skip
    """One row per defeater of *doc*: ``{"id", "kind", "state", "detail", "since"}``;
    *allow* names next-generation variants a continue gate is deciding about."""
    gens: dict | str | None = None
    out = []
    for d in doc["defeaters"]:
        kind, binds = d["kind"], doc["binds"]
        if kind == "threshold":
            out.append(_threshold(repo, d, binds))
        elif kind == "monitor-fnr":
            out.append(_fnr(repo, d))
        elif kind == "coverage":
            out.append(_coverage(repo, d, now_ms))
        elif kind == "generation":
            if gens is None:
                try:
                    gens = generations(folder)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    gens = f"the lineage cannot be read: {exc}"
            out.append(_generation(d, binds, gens, allow))
        else:
            out.append(_drift(repo, d, root, folder))
    return out


__all__ = ["evaluate", "generations"]
