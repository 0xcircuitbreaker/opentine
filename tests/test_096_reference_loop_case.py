"""0.96: a sample safety case over the reference loop verifies; a planted crossing flips it."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
if str(EXAMPLES) not in sys.path:
    sys.path.insert(0, str(EXAMPLES))

from reference_loop.case import T, plant_crossing, sample_case  # noqa: E402
from reference_loop.loop import run_loop  # noqa: E402
from reference_loop.models import StubModel  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_the_sample_case_verifies_and_a_planted_crossing_invalidates_it(tmp_path):
    from opentine._containment_records import rfc3339

    work = tmp_path / "w"
    run_loop(work, steps=2, model=StubModel(hack_at=None, regress_at=None))
    made = sample_case(work)
    body = made["verify"]
    assert body["status"] == "verified", body
    assert made["generation"] >= 1 and len(body["leaves"]) == made["leaves"] > 1
    assert all(leaf["ok"] for leaf in body["leaves"])
    assert "safe" not in repr(body).lower()
    after = plant_crossing(work, made["case"])
    assert after["status"] == "invalid"
    assert [d["state"] for d in after["defeaters"]] == ["defeated", "clear"]
    assert after["clock"]["started_at"] == rfc3339(T + 600)
