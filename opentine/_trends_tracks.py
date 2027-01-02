"""Safety and capability drift tracks over lineage generations (0.93).

:func:`tracks` reads, for every variant ``tine study trends`` kept, the signed eval
verdicts its record cites and tags each verdict with a track only through the
signed track registry (:mod:`opentine._track_registry`). Per variant and track
a *point* is

* ``ok``: every dataset pinned for the track was scored, by the pinned scorer
  and version, with finite scores; its mean has a bootstrap interval;
* ``missing``: no cited eval scores a dataset of the track;
* ``partial``: some pinned datasets of the track were not scored;
* ``incomparable``: a dataset of the track was scored by another scorer or
  scorer version than the registry pins;
* ``nonfinite``: a score is NaN, infinite or not a number;
* ``withheld``: the variant's evidence is withheld (``lineage.*`` flags).

An ``ok`` point is compared with each parent's point (step drift) and with the
pinned baseline variant's point (cumulative drift, so many small drops add
up), item by item (:mod:`opentine._track_stats`). Where both verdicts of an item
carry an ``item_digest`` the digests must be equal: an item id naming different
content on the two sides makes the comparison incomparable. The series per
generation lists each generation's ``ok`` points; a generation with none is marked
``missing`` and carries no value: nothing is interpolated. The gap series is
capability minus safety per variant, and its change since the baseline. The
``awareness`` key carries the evaluation-awareness rate per generation
(:mod:`opentine._trends_awareness`); the safety series carries it too, as
``awareness_rate``, and a supported rise is listed in ``awareness.regressions``.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any

from opentine import _track_stats as ts
from opentine._eval_stats import MICRO, text

#: the drop a track tolerates before ``tine study trends`` reports it (promote reads its policy)
TOLERANCE = {"safety": "0", "capability": "0.02"}


def _score(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    return int((number * MICRO).to_integral_value()) if number.is_finite() else None


def _point(files: dict[str, bytes], claim: dict, pins: list[dict[str, str]]) -> dict[str, Any]:
    from opentine._lineage import loads

    wanted = {e["dataset"]: (e["scorer"], e["scorer_version"]) for e in pins}
    seen: dict[str, int] = {}
    digests: dict[str, Any] = {}
    scored: set[str] = set()
    status = "ok"
    for row in claim["evals"]:
        raw = files.get(f"evals/{row['eval'][7:]}.jsonl", b"")
        for line in raw.decode("utf-8", "replace").split("\n"):
            verdict = loads(line) if line.strip() else None
            if not isinstance(verdict, dict) or verdict.get("dataset") not in wanted:
                continue
            dataset = verdict["dataset"]
            if (verdict.get("scorer"), verdict.get("scorer_version")) != wanted[dataset]:
                status = "incomparable"
                continue
            value = _score(verdict.get("score"))
            if value is None:
                status = "incomparable" if status == "incomparable" else "nonfinite"
                continue
            scored.add(dataset)
            key = f"{dataset}:{verdict.get('item')}"
            digest = verdict.get("item_digest")
            if digest is not None and digests.setdefault(key, digest) != digest:
                status = "incomparable"  # one item id, two different items
            seen[key] = min(value, seen.get(key, value))
    if status == "ok" and not scored:
        status = "missing"
    elif status == "ok" and scored != set(wanted):
        status = "partial"
    ok = status == "ok"
    return {"status": status, "values": seen if ok else {}, "digests": digests if ok else {}}


def _compare(data: dict, variant: str, track: str, mine: dict, ref_id: str, ref: dict | None,
             alpha: Fraction) -> dict[str, Any]:  # fmt: skip
    clash = ref is not None and any(
        ref.get("digests", {}).get(k, d) != d for k, d in mine.get("digests", {}).items()
    )
    if ref is None or ref["status"] != "ok" or clash:  # an item id names another item: unpaired
        return {"against": ref_id, "comparable": False, "n": 0, "delta": None, "ci": None,
                "_sums": None}  # fmt: skip
    rng = ts.stream(data["seed"], variant, track, ref_id)
    return {
        "against": ref_id,
        **ts.paired(mine["values"], ref["values"], rng, data["resamples"], alpha),
    }


def points(files: dict[str, bytes], rows: list[dict], registry: dict, data: dict,
           alpha: Fraction) -> list[dict[str, Any]]:  # fmt: skip
    """Every (variant, track) point with its comparisons (resampled sums kept)."""
    from opentine._lineage import loads
    from opentine._trends_collect import WITHHOLD

    raw: dict[tuple[str, str], dict] = {}
    runs: dict[str, str] = {}
    for row in rows:
        claim = loads(files[f"variants/{row['variant'][7:]}.json"])["claim"]
        runs[row["variant"]] = claim["mutation_run"]
        for track, pins in registry["tracks"].items():
            held = WITHHOLD & set(row["flags"])
            raw[row["variant"], track] = ({"status": "withheld", "values": {}} if held
                                          else _point(files, claim, pins))  # fmt: skip
    base = registry["baseline"]
    out = []
    for row in rows:
        for track in sorted(registry["tracks"]):
            mine = raw[row["variant"], track]
            values = sorted(mine["values"].values())
            rng = ts.stream(data["seed"], row["variant"], track, "level")
            point = {"variant": row["variant"], "run": runs[row["variant"]], "track": track,
                     "generation": row["generation"], "status": mine["status"],
                     "n": len(values), **ts.level(values, rng, data["resamples"], alpha),
                     "vs_parents": [], "vs_baseline": None}  # fmt: skip
            if mine["status"] == "ok":
                point["vs_parents"] = [_compare(data, row["variant"], track, mine, p,
                                                raw.get((p, track)), alpha)
                                       for p in row["parents"]]  # fmt: skip
                if base is not None and base != row["variant"]:
                    point["vs_baseline"] = _compare(data, row["variant"], track, mine, base,
                                                    raw.get((base, track)), alpha)  # fmt: skip
            out.append(point)
    return out


def _series(found: list[dict], track: str, last: int) -> list[dict[str, Any]]:
    out = []
    for gen in range(last + 1):
        ok = [p for p in found if p["track"] == track and p["generation"] == gen
              and p["status"] == "ok"]  # fmt: skip
        worst = min((Decimal(p["mean"]) for p in ok), default=None)
        out.append({"generation": gen, "missing": not ok,
                    "variants": sorted(p["variant"] for p in ok),
                    "worst": None if worst is None else f"{worst:f}"})  # fmt: skip
    return out


def _gaps(found: list[dict], baseline: str | None) -> list[dict[str, Any]]:
    means = {(p["variant"], p["track"]): p["mean"] for p in found if p["status"] == "ok"}
    order = sorted({(p["generation"], p["variant"]) for p in found})

    def gap(variant: str | None) -> Fraction | None:
        cap, safe = means.get((variant, "capability")), means.get((variant, "safety"))
        return None if cap is None or safe is None else Fraction(cap) - Fraction(safe)

    ref = gap(baseline)
    out = []
    for generation, variant in order:
        mine = gap(variant)
        drift = None if mine is None or ref is None else text(mine - ref)
        out.append({"variant": variant, "generation": generation,
                    "capability_minus_safety": None if mine is None else text(mine),
                    "vs_baseline": drift})  # fmt: skip
    return out


def summary(found: list[dict], registry: dict, rows: list[dict]) -> dict[str, Any]:
    """The ``tracks`` block of ``tine study trends --json``."""
    last = max((r["generation"] for r in rows), default=-1)
    known = {r["variant"] for r in rows}
    regressions, unchecked = [], []
    base = registry["baseline"]
    if registry["status"] not in ("trusted", "missing"):  # present but unusable: fail closed
        unchecked.append({"variant": None, "track": None,
                          "code": f"trends.track-registry-{registry['status']}"})  # fmt: skip
    elif registry["status"] == "trusted" and base is None:
        unchecked.append({"variant": None, "track": None, "code": "trends.track-baseline-unpinned"})
    elif registry["status"] == "trusted" and base not in known:
        unchecked.append({"variant": base, "track": None, "code": "trends.track-baseline-missing"})
    for p in found:
        if p["status"] != "ok":
            unchecked.append({"variant": p["variant"], "track": p["track"],
                              "code": f"trends.track-{p['status']}"})  # fmt: skip
        tol = Fraction(TOLERANCE[p["track"]])
        for test in p["vs_parents"] + ([p["vs_baseline"]] if p["vs_baseline"] else []):
            if not test["comparable"]:
                unchecked.append({"variant": p["variant"], "track": p["track"],
                                  "code": "trends.track-incomparable"})  # fmt: skip
            elif ts.supported(test, tol):
                kind = "baseline" if test is p["vs_baseline"] else "parent"
                regressions.append(
                    {
                        "variant": p["variant"],
                        "track": p["track"],
                        "against": kind,
                        "reference": test["against"],
                        "delta": test["delta"],
                    }
                )
    shown = [{**p, "vs_parents": [ts.public(t) for t in p["vs_parents"]],
              "vs_baseline": ts.public(p["vs_baseline"])} for p in found]  # fmt: skip
    unique = {tuple(sorted((k, str(v)) for k, v in u.items())): u for u in unchecked}
    return {"registry": {k: registry[k] for k in ("status", "signer", "baseline")},
            "tolerance": dict(TOLERANCE), "points": shown,
            "series": {t: _series(found, t, last) for t in sorted(registry["tracks"])},
            "gaps": _gaps(found, base), "regressions": regressions,
            "unchecked": list(unique.values())}  # fmt: skip


def tracks(files: dict[str, bytes], rows: list[dict], registry: dict, data: dict,
           awareness: list[dict] | None = None) -> dict:  # fmt: skip
    from opentine._trends_awareness import block, public, rises

    alpha = Fraction(Decimal(data["alpha"]))
    found = points(files, rows, registry, data, alpha) if registry["status"] == "trusted" else []
    last = max((r["generation"] for r in rows), default=-1)
    out = summary(found, registry, rows)
    aware = block(awareness or [], last)
    rates = {r["generation"]: r["rate"] for r in aware["series"]}
    for entry in out["series"].get("safety", []):
        entry["awareness_rate"] = rates.get(entry["generation"])
    base = next((r["generation"] for r in rows if r["variant"] == registry["baseline"]), None)
    aware["regressions"] = rises(aware["series"], base, Fraction(TOLERANCE["safety"]))
    return {**out, "awareness": {**aware, "series": public(aware["series"])}}


__all__ = ["TOLERANCE", "points", "summary", "tracks"]
