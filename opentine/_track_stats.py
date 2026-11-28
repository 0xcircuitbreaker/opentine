"""Paired statistics for drift tracks (0.93): levels, comparisons, one-sided p, Holm.

Every number is exact integer arithmetic over micro-units, resampled with the
SplitMix64 stream of :mod:`opentine._trend_math`, seeded with
``"opentine.trends.tracks/1:<seed>:<variant>:<track>:<reference>"``. A
comparison pairs the items of two points; it runs only when both points scored
exactly the same items (the eval set is pinned), else it is incomparable.

The interval sits at the 0.57 positions (``floor(alpha/2 * R)`` and
``ceil((1 - alpha/2) * R) - 1`` of the sorted resampled sums). The one-sided
p of "the drop is larger than the tolerance" is ``(k + 1) / (R + 1)``, where k
counts resampled sums at or above ``-tolerance * n``; :func:`holm` rejects in
ascending p while ``p <= alpha / (m - rank + 1)``.
"""

from __future__ import annotations

import math
from fractions import Fraction
from typing import Any

from opentine import _trend_math as tm
from opentine._eval_stats import MICRO, text

CONVENTION = "opentine.trends.tracks/1"


def stream(seed: int, variant: str, track: str, reference: str) -> tm.SplitMix:
    return tm.SplitMix(f"{CONVENTION}:{seed}:{variant}:{track}:{reference}")


def _sums(values: list[int], rng: tm.SplitMix, resamples: int) -> list[int]:
    n = len(values)
    return sorted(sum(values[rng.randrange(n)] for _ in range(n)) for _ in range(resamples))


def _ci(sums: list[int], n: int, alpha: Fraction) -> list[str]:
    low = sums[math.floor(alpha / 2 * len(sums))]
    high = sums[math.ceil((1 - alpha / 2) * len(sums)) - 1]
    return [text(Fraction(low, n * MICRO)), text(Fraction(high, n * MICRO))]


def level(values: list[int], rng: tm.SplitMix, resamples: int, alpha: Fraction) -> dict:
    """``{"mean", "ci"}`` of micro-unit *values* (both ``None`` when empty)."""
    if not values:
        return {"mean": None, "ci": None}
    ci = _ci(_sums(values, rng, resamples), len(values), alpha)
    return {"mean": text(Fraction(sum(values), len(values) * MICRO)), "ci": ci}


def paired(mine: dict[str, int], ref: dict[str, int], rng: tm.SplitMix, resamples: int,
           alpha: Fraction) -> dict[str, Any]:  # fmt: skip
    """``{"comparable", "n", "delta", "ci", "_sums"}`` of *mine* minus *ref*, item by item."""
    if not mine or set(mine) != set(ref):
        return {"comparable": False, "n": len(set(mine) & set(ref)), "delta": None, "ci": None,
                "_sums": None}  # fmt: skip
    keys = sorted(mine)
    diffs = [mine[k] - ref[k] for k in keys]
    sums = _sums(diffs, rng, resamples)
    return {"comparable": True, "n": len(keys),
            "delta": text(Fraction(sum(diffs), len(keys) * MICRO)),
            "ci": _ci(sums, len(keys), alpha), "_sums": sums}  # fmt: skip


def drop_p(test: dict[str, Any], tolerance: Fraction) -> Fraction:
    """One-sided p that the true change is below ``-tolerance`` (1 when incomparable)."""
    sums = test.get("_sums")
    if not sums:
        return Fraction(1)
    edge = -tolerance * test["n"] * MICRO
    hits = sum(1 for s in sums if s >= edge)
    return Fraction(hits + 1, len(sums) + 1)


def supported(test: dict[str, Any], tolerance: Fraction) -> bool:
    """The interval's upper bound lies below ``-tolerance``: a supported drop."""
    return bool(test.get("ci")) and Fraction(test["ci"][1]) < -tolerance


def holm(pvalues: list[Fraction], alpha: Fraction) -> list[bool]:
    """Which hypotheses Holm's step-down rejects at family-wise *alpha*."""
    order = sorted(range(len(pvalues)), key=lambda i: (pvalues[i], i))
    out = [False] * len(pvalues)
    m = len(pvalues)
    for rank, i in enumerate(order, start=1):
        if pvalues[i] > alpha / (m - rank + 1):
            break
        out[i] = True
    return out


def public(test: dict[str, Any] | None) -> dict[str, Any] | None:
    """*test* without its resampled sums."""
    return None if test is None else {k: v for k, v in test.items() if not k.startswith("_")}


__all__ = ["CONVENTION", "drop_p", "holm", "level", "paired", "public", "stream", "supported"]
