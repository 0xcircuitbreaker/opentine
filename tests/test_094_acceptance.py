"""0.94 acceptance: the export half of the loop-inputs release, end to end.

The issue half (ingest -> sweep -> issue -> variant addressing it -> disjoint eval ->
promote, all verifying offline) is ``test_094_loop_inputs_e2e``. This module covers:

1. a scorer bound to an ingest stream under its signed sampling policy writes one
   verdict per batch that scores every sampled run, and the series verifies;
2. a regressing batch raises ``score.regression`` through ``tine alert scan``;
3. a one-step SFT export signs a manifest whose exclusion proof recomputes offline
   with the pinned curator, and an optimizer key cannot export.
"""

from __future__ import annotations

import json

import pytest

from opentine import _alerts_loop, _ingest_rule, _ingest_rule_run
from opentine import _containment_records as records
from tests.ingest_rule_helpers import AT, events, ingest, key, stream_repo  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_094_loop_alerts import _Okrate, _rule, _Sink
from tests.test_094_sft_export import CURATOR, OPTIMIZER, _codes, _export, _verify
from tests.test_094_sft_export import world_fixture as _world  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def test_scored_ingest_verifies_and_a_regression_alerts(stream_repo):  # noqa: F811
    repo = stream_repo
    doc = _ingest_rule.build(repo, "quality", "live", "python:sc/okrate.py:score",
                             issued_at=AT, floor=0.5)  # fmt: skip
    rule = _ingest_rule.record(repo, doc, key("policy"))
    ingest(repo, events(6, 2, ok=True))
    ingest(repo, events(6, 2, ok=False, start=6), at=1)
    _ingest_rule_run.run(repo, rule, key("runner"), at=AT, scorer_for=lambda _r: _Okrate())
    report = _ingest_rule_run.verify(repo, rule)
    fails = [f for f in report["findings"] if f["level"] == "fail"]
    assert fails == [], fails
    assert len(report["series"]) == 2
    assert all(p["unscored"] == 0 for p in report["series"])
    sink = _Sink()
    body = _alerts_loop.scan(repo, [_rule("score.regression")], senders={"otlp": sink}, at=AT)
    assert [a["on"] for a in body["alerts"]] == ["score.regression"]
    assert len(sink.bodies) == 1


def test_one_step_sft_export_proof_verifies_offline(world):
    with pytest.raises(PermissionError, match="sft.signer"):
        _export(world, key=OPTIMIZER)
    row = _export(world)
    assert {r for e in row["excluded"] for r in e["reasons"]} == {
        "tainted", "canary", "holdout", "contaminated", "probe"}  # fmt: skip
    report = _verify(world, signer=records.fingerprint(CURATOR))
    assert report["ok"] and _codes(report) == set(), report
    manifest = json.loads((world["tmp"] / "m.json").read_bytes())
    unpinned = _verify(world, manifest=manifest, signer=None)
    assert not unpinned["ok"] and "sft.signature" in _codes(unpinned)
