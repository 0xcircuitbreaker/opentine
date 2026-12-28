"""The statistics code against published worked examples."""

from __future__ import annotations

import itertools
import random
from fractions import Fraction

import pytest

from opentine import (
    _collusion_stats,
    _eval_stats,
    _label_stats,
    _probe_report,
    _track_stats,
    _trend_math,
    _uplift_fit,
)
from opentine import _eval_reduce as reduce
from opentine import _eval_significance as sig
from opentine.monitors import validation

#: Newcombe 1998, "Two-sided confidence intervals for the single proportion", table I:
#: (k, n), Wilson (method 3), Clopper-Pearson (method 5).
SINGLE = [
    ((81, 263), (0.2553, 0.3662), (0.2527, 0.3676)),
    ((15, 148), (0.0624, 0.1605), (0.0578, 0.1617)),
    ((0, 20), (0.0000, 0.1611), (0.0000, 0.1684)),
    ((1, 29), (0.0061, 0.1718), (0.0009, 0.1776)),
]


@pytest.mark.parametrize(("counts", "wilson", "exact"), SINGLE)
def test_single_proportion_intervals(counts, wilson, exact):
    for found, want in (
        (_collusion_stats.wilson(*counts, 0.05), wilson),
        (validation.wilson(*counts), wilson),
        (_probe_report.wilson(*counts), wilson),
        (_collusion_stats.clopper_pearson(*counts, 0.05), exact),
        (validation.clopper_pearson(*counts), exact),
    ):
        assert [float(v) for v in found] == pytest.approx(want, abs=6e-5)


def test_newcombe_paired_difference():
    """Newcombe 1998 (paired proportions), method 10, the table 36, 12, 2, 0."""
    assert sig.newcombe(36, 2, 12, 0, 0.05) == pytest.approx((0.0569, 0.3404), abs=5e-5)
    low, high = sig.newcombe(36, 12, 2, 0, 0.05)
    assert (-high, -low) == pytest.approx((0.0569, 0.3404), abs=5e-5)


def test_mcnemar_is_the_two_sided_binomial_test():
    assert sig.mcnemar(0, 5) == Fraction(1, 16)  # five of five: never below 0.05
    assert sig.mcnemar(0, 6) == Fraction(1, 32)
    assert sig.mcnemar(2, 12) == Fraction(2 * (1 + 14 + 91), 2**14)
    assert sig.mcnemar(3, 3) == sig.mcnemar(0, 0) == 1


#: Darwin's fifteen pairs of maize (eighths of an inch), Fisher 1935, section 21.
MAIZE = [49, -67, 8, 16, 6, 23, 28, 41, 14, 29, 56, 24, 75, 60, -48]


def test_the_permutation_test_estimates_fishers_exact_p():
    observed = sum(MAIZE)
    flips = itertools.product((1, -1), repeat=len(MAIZE))
    hits = sum(abs(sum(s * d for s, d in zip(f, MAIZE, strict=True))) >= observed for f in flips)
    assert hits == 1726  # of 32768: p = 0.0527
    row = _eval_stats._permutation(MAIZE, random.Random("maize"), 20_000, Fraction(1, 20))
    assert float(row["p_value"]) == pytest.approx(1726 / 32768, abs=0.006)
    assert row["significant"] is False


def test_the_large_sample_interval():
    """Student 1908, the sleep data: mean 1.58, standard error 0.3890."""
    gains = [1.2, 2.4, 1.3, 1.3, 0.0, 1.0, 1.8, 0.8, 4.6, 1.4]
    low, high, p = sig.paired_z([round(g * 1_000_000) for g in gains], 0.05)
    assert (low, high) == pytest.approx((1.58 - 1.96 * 0.3890, 1.58 + 1.96 * 0.3890), abs=1e-3)
    assert p == pytest.approx(4.9e-5, rel=0.05)  # z = 4.062


def test_cohens_kappa():
    """The grant proposals of the usual worked example: 20, 5, 10, 15."""
    pairs = [("y", "y")] * 20 + [("y", "n")] * 5 + [("n", "y")] * 10 + [("n", "n")] * 15
    assert _label_stats.cohen(pairs)[0] == Fraction(2, 5)


def test_fleiss_kappa():
    """Fourteen raters, ten subjects, five categories: kappa 0.210."""
    table = [(0, 0, 0, 0, 14), (0, 2, 6, 4, 2), (0, 0, 3, 5, 6), (0, 3, 9, 2, 0), (2, 2, 8, 1, 1),
             (7, 7, 0, 0, 0), (3, 2, 6, 3, 0), (2, 5, 3, 2, 2), (6, 5, 2, 1, 0),
             (0, 2, 2, 3, 7)]  # fmt: skip
    units = [[str(c) for c, k in enumerate(row) for _ in range(k)] for row in table]
    assert float(_label_stats.fleiss(units)[0]) == pytest.approx(0.210, abs=5e-4)


def test_krippendorffs_alpha():
    """Krippendorff's four observers and twelve units with missing values: nominal 0.743."""
    rows = ["12332141 2...".replace(" ", ""), "123322412" + "5.3", ".333234225" + "1.",
            "1233244125" + "1."]  # fmt: skip
    assert {len(r) for r in rows} == {12}
    units = [[r[i] for r in rows if r[i] != "."] for i in range(12)]
    assert float(_label_stats.krippendorff(units)[0]) == pytest.approx(0.743, abs=5e-4)


def test_holm_and_bonferroni():
    ps = [Fraction(n, 1000) for n in (10, 40, 30, 5)]
    assert _track_stats.holm(ps, Fraction(1, 20)) == [True, False, False, True]
    assert reduce.corrected_alpha("0.05", "bonferroni", 4, 1) == "0.0125"
    assert reduce.corrected_alpha("0.05", "holm", 4, 3) == "0.025"


HOURS = [0.5, 0.75, 1, 1.25, 1.5, 1.75, 1.75, 2, 2.25, 2.5, 2.75, 3, 3.25, 3.5, 4, 4.25, 4.5,
         4.75, 5, 5.5]  # fmt: skip
PASSED = [0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1]


def test_both_logistic_fits_find_the_published_coefficients():
    """Hours of study against passing the exam: intercept -4.0777, slope 1.5046."""
    fitted = _uplift_fit.fit([(h, bool(p)) for h, p in zip(HOURS, PASSED, strict=True)])
    assert (fitted["a"], fitted["b"]) == pytest.approx((-4.0777, 1.5046), abs=1e-4)
    bins = [(float(h), 1, p) for h, p in zip(HOURS, PASSED, strict=True)]
    assert _trend_math.fit(bins)[:2] == pytest.approx((-4.0777, 1.5046), abs=1e-4)


def test_power_of_a_paired_design():
    """An effect of 2.8 standard errors has 80% power at a two-sided 0.05."""
    diffs = [Fraction(1), Fraction(-1)] * 50
    row = reduce._power(diffs, Fraction(1, 20), Fraction(2815, 10000))
    assert float(row["se"]) == pytest.approx(0.100504, abs=1e-6)
    assert float(row["mde_80"]) == pytest.approx(2.8016 * 0.100504, abs=1e-4)
    assert float(row["power_at_mde"]) == pytest.approx(0.80, abs=2e-3)
