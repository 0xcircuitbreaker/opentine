"""The significance result every ``tine eval compare`` reports.

:func:`significance` pairs the items of two verified evals and says, per metric,
how large the change is, in what interval, with what p-value and whether it may be
called significant. The unit is one dataset item: epochs of an item are averaged
and, under a cluster key, the items of a cluster too (:mod:`opentine._eval_reduce`).

``pass_rate``, one verdict per item
    ``mcnemar-exact``: the two-sided binomial test of the discordant pairs, exact.
    ``newcombe``: Newcombe's score interval for a paired difference of proportions
    (1998, method 10), built from two Wilson intervals. ``score`` uses the pair too above
    :data:`LARGE_N` items when every score is 0 or 1.
``score``, and ``pass_rate`` over epochs or clusters
    ``permutation`` and ``paired-bootstrap`` of :mod:`opentine._eval_stats`; above
    :data:`LARGE_N` units ``paired-z`` and ``normal``. The normal approximation needs
    changes, not only items: with fewer than :data:`MIN_CHANGED` the p-value stays the
    permutation test's.

A change is significant only with at least :data:`MIN_N` units, ``p < alpha`` and an
interval that excludes 0. Anything else carries a ``reason``: ``eval-not-verified``,
``no-shared-items``, ``not-comparable`` (a shared item, the scorer or the threshold
differs), ``coverage-missing`` or ``clusters-differ`` (what counts as one unit is not
known), ``items-differ`` (an item, or an epoch of one, was scored on one side only, so
the shared rest may be a chosen part; ``unpaired`` counts them), ``sample-too-small``,
``interval-unresolved`` (too few resamples for alpha)
or ``not-significant``. The metrics are tested separately, each at ``alpha``.
"""

from __future__ import annotations

import math
import random
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from fractions import Fraction
from statistics import NormalDist
from typing import Any

from opentine import _eval_stats as stats
from opentine._eval_coverage import base_id
from opentine._eval_reduce import reduced, units

CONVENTION = "opentine.eval-significance/1"
MIN_N = 10
LARGE_N = 1000
MIN_CHANGED = 30
REASONS = ("eval-not-verified", "no-shared-items", "not-comparable", "coverage-missing",
           "clusters-differ", "items-differ", "sample-too-small", "interval-unresolved",
           "not-significant")  # fmt: skip
_PLACES = Decimal("0.000001")


def mcnemar(lost: int, gained: int) -> Fraction:
    """Exact two-sided McNemar p-value of *lost* and *gained* discordant pairs."""
    n = lost + gained
    tail = term = 1
    for i in range(min(lost, gained)):  # term = C(n, i + 1), from C(n, i)
        term = term * (n - i) // (i + 1)
        tail += term
    return min(Fraction(1), Fraction(2 * tail, 2**n))


def _wilson(k: int, n: int, z: float) -> tuple[float, float]:
    p, z2 = k / n, z * z
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    mid = p + z2 / (2 * n)
    return max(0.0, (mid - half) / (1 + z2 / n)), min(1.0, (mid + half) / (1 + z2 / n))


def newcombe(both: int, lost: int, gained: int, neither: int,
             alpha: float) -> tuple[float, float]:  # fmt: skip
    """The interval of (pass rate after) - (pass rate before) from the paired 2x2 table."""
    n = both + lost + gained + neither
    z = NormalDist().inv_cdf(1 - alpha / 2)
    before, after = both + lost, both + gained
    margins = before * (n - before) * after * (n - after)
    cross = both * neither - lost * gained
    if cross > 0:
        cross = max(cross - n / 2, 0)
    phi = cross / math.sqrt(margins) if margins else 0.0
    p1, p2 = before / n, after / n
    (l1, u1), (l2, u2) = _wilson(before, n, z), _wilson(after, n, z)

    def spread(x: float, y: float) -> float:
        return math.sqrt(max(0.0, x * x - 2 * phi * x * y + y * y))

    delta = p2 - p1
    return (max(-1.0, delta - spread(p2 - l2, u1 - p1)),
            min(1.0, delta + spread(u2 - p2, p1 - l1)))  # fmt: skip


def paired_z(diffs: list[int], alpha: float) -> tuple[float, float, float]:
    """``(low, high, p)`` of the mean of *diffs* (micro-units) by the normal approximation."""
    n = len(diffs)
    mean = sum(diffs) / n
    se = math.sqrt(sum((d - mean) ** 2 for d in diffs) / (n - 1) / n)
    half = NormalDist().inv_cdf(1 - alpha / 2) * se
    p = math.erfc(abs(mean) / se / math.sqrt(2)) if se else float(mean == 0)
    p = max(p, 1e-6)  # below what six places can say
    return (mean - half) / stats.MICRO, (mean + half) / stats.MICRO, p


def _out(value: float | Fraction, rounding: str) -> str:
    """Six places, rounded away from a stronger claim than the number supports."""
    number = (Decimal(value.numerator) / Decimal(value.denominator)
              if isinstance(value, Fraction) else Decimal(repr(value)))  # fmt: skip
    text = f"{number.quantize(_PLACES, rounding=rounding):f}"
    return "0.000000" if text == "-0.000000" else text


def _interval(low: float, high: float) -> list[str]:
    return [_out(low, ROUND_FLOOR), _out(high, ROUND_CEILING)]


def _binary(diffs: list[Fraction], a: dict[str, Fraction], b: dict[str, Fraction],
            alpha: str) -> dict[str, Any]:  # fmt: skip
    lost, gained = diffs.count(Fraction(-1)), diffs.count(Fraction(1))
    both = sum(1 for k in a if k in b and a[k] == b[k] == 1)
    p = mcnemar(lost, gained)
    ci = newcombe(both, lost, gained, len(diffs) - both - lost - gained, float(alpha))
    return {"test": "mcnemar-exact", "interval": "newcombe", "ci": _interval(*ci),
            "p_value": _out(p, ROUND_CEILING), "_p": p,
            "discordant": {"lost": lost, "gained": gained}}  # fmt: skip


def _resampled(diffs: list[Fraction], name: str, alpha: str, seed: int,
               resamples: int) -> dict[str, Any]:  # fmt: skip
    micro = [round(d * stats.MICRO) for d in diffs]
    level = Fraction(Decimal(alpha))
    if len(micro) > LARGE_N:
        low, high, p = paired_z(micro, float(alpha))
        test, changed = "paired-z", [d for d in micro if d]
        if len(changed) < MIN_CHANGED:
            rng = random.Random(f"{CONVENTION}:{seed}:{name}:permutation")
            row = stats._permutation(changed, rng, resamples, level)
            test, p = "permutation", Fraction(row["p_value"])
        return {"test": test, "interval": "normal", "ci": _interval(low, high),
                "p_value": _out(p, ROUND_CEILING), "_p": Fraction(p)}  # fmt: skip
    rng = random.Random(f"{CONVENTION}:{seed}:{name}:permutation")
    p = stats._permutation(micro, rng, resamples, level)["p_value"]
    ci = None
    if level / 2 * resamples >= 1:
        rng = random.Random(f"{CONVENTION}:{seed}:{name}:bootstrap")
        ci = stats._bootstrap(micro, rng, resamples, level)["ci"]
    return {"test": "permutation", "interval": "paired-bootstrap", "ci": ci, "p_value": p,
            "_p": Fraction(p)}  # fmt: skip


def _comparable(left: list[dict], right: list[dict], epochs: tuple[int, int]) -> bool:
    configs = {(r["scorer"], r["scorer_version"], r["threshold"]) for r in (*left, *right)}
    digests = [{base_id(r["item"], e): r["item_digest"] for r in rows}
               for rows, e in ((left, epochs[0]), (right, epochs[1]))]  # fmt: skip
    shared = set(digests[0]) & set(digests[1])
    return len(configs) == 1 and all(digests[0][k] == digests[1][k] for k in shared)


def _unpaired(left: list[dict], right: list[dict], epochs: tuple[int, int],
              paired: set[str]) -> dict[str, int]:  # fmt: skip
    """How many items of each side are not compared: absent, or short of an epoch."""
    return {side: len({base_id(row["item"], e) for row in rows} - paired)
            for side, rows, e in zip("ab", (left, right), epochs, strict=True)}  # fmt: skip


def _reason(row: dict[str, Any], n: int, comparable: bool, level: Fraction,
            unpaired: dict[str, int]) -> str | None:  # fmt: skip
    if not comparable:
        return "not-comparable"
    if any(unpaired.values()):
        return "items-differ"
    if n < MIN_N:
        return "sample-too-small"
    if row["ci"] is None:
        return "interval-unresolved"
    apart = Decimal(row["ci"][0]) > 0 or Decimal(row["ci"][1]) < 0
    return None if row["_p"] < level and apart else "not-significant"


def significance(left: list[dict[str, Any]], right: list[dict[str, Any]], *, ok: bool,
                 alpha: str = "0.05", seed: int = 0, resamples: int = stats.DEFAULT_RESAMPLES,
                 epochs: tuple[int, int] = (1, 1),
                 clusters: dict[str, str] | None = None,
                 refused: str | None = None) -> dict[str, Any]:  # fmt: skip
    """``right`` against ``left``: n and, per metric, delta, interval, p-value and the call.

    *refused* is a reason the caller found to compute nothing."""
    stats.check("permutation", alpha, seed, resamples)
    out: dict[str, Any] = {"convention": CONVENTION, "n": 0, "min_n": MIN_N, "alpha": alpha,
                           "seed": seed, "resamples": resamples, "metrics": {},
                           "unit": "cluster" if clusters else "item", "significant": [],
                           "reason": None}  # fmt: skip
    if not ok or refused:
        return {**out, "reason": refused if ok else "eval-not-verified"}
    comparable = _comparable(left, right, epochs)
    for name in stats.METRICS:
        a, b = (reduced(rows, e, name, "mean")
                for rows, e in zip((left, right), epochs, strict=True))  # fmt: skip
        diffs = list(units(a, b, clusters).values())
        out["n"], out["unpaired"] = len(diffs), _unpaired(left, right, epochs, set(a) & set(b))
        n = len(diffs)
        if not n:
            return {**out, "reason": "no-shared-items"}
        bits = name == "pass_rate" or n > LARGE_N and {*a.values(), *b.values()} <= {0, 1}
        binary = bits and epochs == (1, 1) and not clusters
        row = (_binary(diffs, a, b, alpha) if binary
               else _resampled(diffs, name, alpha, seed, resamples))  # fmt: skip
        row["reason"] = _reason(row, n, comparable, Fraction(Decimal(alpha)), out["unpaired"])
        row["significant"] = row["reason"] is None
        delta = sum(diffs, Fraction(0)) / n
        out["metrics"][name] = {"delta": stats.text(delta),
                                **{k: v for k, v in row.items() if k != "_p"}}  # fmt: skip
        if row["significant"]:
            out["significant"].append(name)
    if not out["significant"]:
        out["reason"] = out["metrics"]["pass_rate"]["reason"]
    return out


__all__ = ["CONVENTION", "LARGE_N", "MIN_CHANGED", "MIN_N", "REASONS", "mcnemar", "newcombe",
           "paired_z", "significance"]  # fmt: skip
