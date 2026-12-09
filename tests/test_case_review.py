"""0.96 review: a parentless next variant, a missing lineage argument, a future-dated
defeating record and leaves whose binding the record cannot confirm."""

from __future__ import annotations

import pytest

from opentine import _case, _threshold
from opentine import _continue_decision as cd
from opentine._lineage import record as lineage_record
from tests.governance_helpers import (  # noqa: F401
    RUNS,
    T0,
    art,
    key,
    rfc,
    verify,
    world_fixture,
)
from tests.key_roles_helpers import isolated_trust_config  # noqa: E402,F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _root_variant(world):
    """The loop drops the parent link so its next variant reads as generation 0."""
    lineage_record(key("optimizer"), run=RUNS[2], artifacts=art(2), store=world["lineage"],
                   parents=[], loop="ref", at=rfc(T0))  # fmt: skip
    return RUNS[2]


def test_a_parentless_variant_in_a_lineage_with_a_case_is_refused_under_rsi(world):
    run = _root_variant(world)
    refused, _ = cd.findings({"profile": "rsi"}, world["root"], run, world["lineage"],
                             now=T0 + 3600)  # fmt: skip
    assert [r["code"] for r in refused] == [cd.CODE]


def test_without_rsi_a_parentless_variant_is_only_advised(world):
    run = _root_variant(world)
    refused, advised = cd.findings({}, world["root"], run, world["lineage"], now=T0 + 3600)
    assert refused == [] and [a["code"] for a in advised] == [f"advisory:{cd.CODE}"]


def test_a_missing_lineage_argument_reads_the_repository_lineage(world):
    from tests.governance_helpers import add_generation

    add_generation(world, 2)
    refused, _ = cd.findings({"profile": "rsi"}, world["root"], RUNS[2], None, now=T0 + 3600)
    assert [r["code"] for r in refused] == [cd.CODE]


def test_an_unreadable_lineage_with_cases_fails_closed_under_rsi(world, tmp_path):
    refused, _ = cd.findings({"profile": "rsi"}, world["root"], RUNS[1], tmp_path / "gone",
                             now=T0 + 3600)  # fmt: skip
    assert [r["code"] for r in refused] == [cd.CODE]


def test_a_future_dated_defeating_record_starts_the_clock_no_later_than_now(world):
    _threshold.determine(world["repo"], key("policy"), threshold="ai-rnd", lineage="ref",
                         generation=1, variant=world["variants"][1], observed="0.9",
                         evidence=[], now=T0 + 10 * 86400)  # fmt: skip
    now = T0 + 3600
    body = verify(world, now=now)
    assert body["status"] == "invalid"
    assert body["clock"]["started_at"] == rfc(now)
    assert body["clock"]["remaining_s"] <= 72 * 3600


def test_each_leaf_says_whether_its_record_confirms_the_binding(world):
    rows = {r["node"]: r for r in verify(world)["leaves"]}
    assert rows["E1"]["binding"] == "confirmed" and rows["E2"]["binding"] == "confirmed"
    oid = _case.create(world["repo"], key("policy"), _with_unbound_leaf(world), now=T0 + 200)[0]
    rows = {r["node"]: r for r in verify(world, oid)["leaves"]}
    assert rows["E3"]["ok"] and rows["E3"]["binding"] == "declared"


def _with_unbound_leaf(world):
    from opentine import _containment_records as records
    from tests.governance_helpers import document

    anchor = records.anchor(world["repo"], "x", "x")
    oid = records.record(world["repo"], anchor, {"convention": "example/1"}, key("eval"),
                         "governance:test:x")  # fmt: skip
    doc = document(world)
    v = world["variants"][1]
    doc["nodes"][1]["supported_by"].append("E3")
    doc["nodes"].append({"id": "E3", "type": "evidence", "text": "x", "record": oid,
                         "binds": {"variant": v, "generation": 1}, "role": None})  # fmt: skip
    return doc
