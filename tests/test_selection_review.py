"""0.92 review: a lower-count copy of a rejects segment and unscorable bisect rows."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest

from opentine._lineage import read_folder
from opentine._lineage_bisect import value
from opentine.promotion.selection import count
from tests.selection_helpers import accept

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
PLAN = "cd" * 32
ROOT = "ab" * 32
RUN = "run:sha256:" + "7" * 64


def test_a_later_record_cannot_shrink_a_rejects_segment(tmp_path):
    lineage = tmp_path / "lineage"
    accept(lineage, PLAN, ["sha256:" + "1" * 64], segment={"root": ROOT, "count": 20})
    accept(lineage, PLAN, ["sha256:" + "2" * 64], seed="5a" * 32,
           segment={"root": ROOT, "count": 1}, at="2099-01-01T00:00:00Z")  # fmt: skip
    found, _ = count(read_folder(lineage), PLAN)
    assert found == 2 + 20


def _files(scores) -> tuple[dict, dict]:
    rows = b"".join(json.dumps({"run": RUN, "passed": True, "score": s}).encode() + b"\n"
                    for s in scores)  # fmt: skip
    return {f"evals/{'e' * 64}.jsonl": rows}, {
        "mutation_run": RUN,
        "evals": [{"eval": "sha256:" + "e" * 64}],
    }


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity", None, True, "x", 1e309])
def test_an_unscorable_or_non_finite_score_gives_no_metric(bad):
    files, claim = _files([1, bad])
    assert value(files, claim, "score") is None


def test_finite_scores_still_score():
    files, claim = _files([1, 0.5])
    assert value(files, claim, "score") == Decimal("0.75")
