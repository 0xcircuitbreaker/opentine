"""0.96: a signed safety case re-checks offline and defeaters flip it to invalid.

Hostile attempts: a planted threshold crossing, a lowered limit over an old
observation, a missing determination or registry entry (fail closed), a stale
leaf about another generation, a leaf whose record binds another generation, a
leaf signed by the optimizer key, a forged signer field, an edited document, a
new lineage generation, and an optimizer key signing cases and thresholds.
"""

from __future__ import annotations

import pytest

from opentine import _case, _threshold
from opentine import _containment_records as records
from opentine.repository._attest import attest
from tests.governance_helpers import (  # noqa: F401
    LIMIT,
    T0,
    add_generation,
    document,
    evidence,
    fpr,
    key,
    verify,
    world_fixture,
)
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _words(body: dict) -> str:
    return repr(body).lower()


def test_the_sample_case_verifies_and_never_says_safe(world):
    body = verify(world)
    assert body["status"] == "verified", body
    assert [r["ok"] for r in body["leaves"]] == [True, True]
    assert [d["state"] for d in body["defeaters"]] == ["clear", "clear"]
    assert body["clock"] is None and body["digest"] == world["digest"]
    assert "safe" not in _words(body)


def test_a_planted_threshold_crossing_invalidates_and_starts_the_update_clock(world):
    _threshold.determine(world["repo"], key("policy"), threshold="ai-rnd", lineage="ref",
                         generation=1, variant=world["variants"][1], observed="0.62",
                         evidence=[world["ev"]], now=T0 + 600)  # fmt: skip
    body = verify(world, now=T0 + 3600)
    assert body["status"] == "invalid"
    assert body["defeaters"][0]["state"] == "defeated"
    clock = body["clock"]
    assert clock["started_at"] == records.rfc3339(T0 + 600)
    assert clock["due_at"] == records.rfc3339(T0 + 600 + 72 * 3600)
    assert clock["overdue"] is False and clock["remaining_s"] == 72 * 3600 - 3000
    assert verify(world, now=T0 + 600 + 72 * 3600 + 1)["clock"]["overdue"] is True
    assert "safe" not in _words(body)


def test_a_lowered_limit_crosses_an_old_observation(world):
    lower = {**LIMIT, "value": "0.3"}
    _threshold.add(world["repo"], key("policy"), threshold="ai-rnd", revision=2,
                   framework="example-framework", version="3.1", tier="AI R&D-4", limit=lower,
                   now=T0 + 300)  # fmt: skip
    rows = _threshold.determinations(world["repo"], "ai-rnd")
    assert [(r["counted"], r["claim"]["crossed"], r["crossed_now"]) for r in rows] == [
        (True, False, True)
    ]
    assert verify(world)["defeaters"][0]["state"] == "defeated"


def test_conflicting_entries_at_one_revision_leave_no_current_entry(world):
    _threshold.add(world["repo"], key("policy"), threshold="ai-rnd", revision=1,
                   framework="example-framework", version="3.0", tier="AI R&D-4",
                   limit={**LIMIT, "value": "0.9"}, now=T0 + 5)  # fmt: skip
    entry, why = _threshold.current(world["repo"], "ai-rnd")
    assert entry is None and "conflicting" in why
    assert verify(world)["defeaters"][0]["state"] == "unevaluable"


def test_a_threshold_without_a_determination_for_the_variant_fails_closed(world):
    doc = document(world, defeaters=[{"id": "D1", "kind": "threshold", "threshold": "other"}])
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    body = verify(world, oid)
    assert body["status"] == "invalid" and body["defeaters"][0]["state"] == "unevaluable"
    _threshold.add(world["repo"], key("policy"), threshold="other", revision=1,
                   framework="f", version="1", tier="t", limit=LIMIT, now=T0)  # fmt: skip
    again = verify(world, oid)["defeaters"][0]
    assert again["state"] == "unevaluable" and "no counted determination" in again["detail"]


def test_monitor_and_coverage_defeaters_without_records_fail_closed(world):
    monitor = {"id": "m", "kind": "rules", "config_digest": "sha256:" + "0" * 64}
    doc = document(world, defeaters=[
        {"id": "F", "kind": "monitor-fnr", "monitor": monitor, "threshold": 0.5, "max": "0.1"},
        {"id": "C", "kind": "coverage", "stream": "rl", "monitor": monitor, "threshold": 0.5,
         "min": "0.9"}])  # fmt: skip
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    body = verify(world, oid)
    assert [d["state"] for d in body["defeaters"]] == ["unevaluable", "unevaluable"]
    assert body["status"] == "invalid"


def test_a_new_lineage_generation_defeats_the_case(world):
    add_generation(world, 2)
    body = verify(world)
    assert body["status"] == "invalid"
    assert body["defeaters"][1]["state"] == "defeated"
    assert world["variants"][2] in body["defeaters"][1]["detail"]
    allowed = verify(world, allow={world["variants"][2]})
    assert allowed["status"] == "verified"


def test_a_missing_lineage_folder_fails_closed(world, tmp_path):
    body = _case.verify(world["repo"], world["case"], now=T0, root=world["root"],
                        folder=tmp_path / "nowhere")  # fmt: skip
    assert body["defeaters"][1]["state"] == "unevaluable" and body["status"] == "invalid"


def test_a_stale_leaf_about_another_generation_invalidates(world):
    doc = document(world)
    doc["nodes"][3]["binds"] = {"variant": world["variants"][0], "generation": 0}
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    leaf = verify(world, oid)["leaves"][1]
    assert leaf["ok"] is False and leaf["why"].startswith("stale:")


def test_a_leaf_whose_record_binds_another_generation_invalidates(world):
    old = evidence(world["repo"], world["variants"][1], 0)
    doc = document(world)
    doc["nodes"][3]["record"] = old
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    body = verify(world, oid)
    assert body["status"] == "invalid" and "generation 0" in body["leaves"][1]["why"]


def test_an_optimizer_signed_leaf_never_counts(world):
    forged = evidence(world["repo"], world["variants"][1], 1, signer="optimizer")
    doc = document(world)
    doc["nodes"][3]["record"] = forged
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    assert verify(world, oid)["leaves"][1]["why"] == "its signer is an optimizer key"


def test_a_forged_signer_field_and_a_wrong_role_never_count(world):
    claim = {"convention": "opentine.example-evidence/1", "variant": world["variants"][1],
             "generation": 1}  # fmt: skip
    target = records.anchor(world["repo"], "example-evidence", "forged")
    forged = attest(world["repo"], target, claim, signer=fpr("eval"), key=key("stranger"),
                    algorithm="ed25519")  # fmt: skip
    doc = document(world)
    doc["nodes"][3]["record"] = forged
    doc["nodes"][2]["role"] = "eval"  # the determination is a policy key's
    oid, _ = _case.create(world["repo"], key("policy"), doc, now=T0)
    leaves = verify(world, oid)["leaves"]
    assert leaves[0]["why"] == "its signer holds no pinned eval role"
    assert "not signed by the key it names" in leaves[1]["why"]


def test_an_edited_case_document_does_not_verify(world):
    doc = document(world)
    claim = {"convention": _case.CONVENTION, "case": doc, "digest": world["digest"],
             "signer": fpr("policy"), "at": records.rfc3339(T0)}  # fmt: skip
    doc["update_within_hours"] = 9999
    anchor = records.anchor(world["repo"], "safety-case", "edited")
    oid = records.record(world["repo"], anchor, claim, key("policy"), "governance:case:edited")
    body = verify(world, oid)
    assert body["status"] == "invalid" and body["structure"] == [
        "the case digest does not match its document"
    ]


@pytest.mark.parametrize("bad", ["cycle", "two-tops", "unsupported", "unknown"])
def test_malformed_graphs_are_refused(world, bad):
    doc = document(world)
    nodes = doc["nodes"]
    if bad == "cycle":
        nodes[1]["supported_by"].append("G")
    elif bad == "two-tops":
        nodes.append({"id": "G2", "type": "claim", "text": "x", "supported_by": ["E1"]})
    elif bad == "unsupported":
        nodes[1]["supported_by"] = []
    else:
        nodes[1]["supported_by"].append("NOPE")
    with pytest.raises(ValueError):
        _case.create(world["repo"], key("policy"), doc, now=T0)


@pytest.mark.parametrize("name", ["optimizer", "eval", "stranger"])
def test_only_a_pinned_policy_key_signs_cases_entries_and_determinations(world, name):
    with pytest.raises(_case.CaseError):
        _case.create(world["repo"], key(name), document(world), now=T0)
    with pytest.raises(_threshold.ThresholdError):
        _threshold.add(world["repo"], key(name), threshold="x", revision=1, framework="f",
                       version="1", tier="t", limit=LIMIT, now=T0)  # fmt: skip
    with pytest.raises(_threshold.ThresholdError):
        _threshold.determine(world["repo"], key(name), threshold="ai-rnd", lineage="ref",
                             generation=1, variant=world["variants"][1], observed="0.9",
                             evidence=[], now=T0)  # fmt: skip


def test_a_case_signed_by_a_key_that_lost_its_role_no_longer_verifies(world):
    from tests.governance_helpers import pin

    (world["repo"].path / "key-roles.toml").unlink()
    pin_roles_without_policy = {"policy": [fpr("stranger")]}
    import json

    text = "version = 1\n[roles]\n" + "".join(
        f"{k} = {json.dumps(v)}\n" for k, v in {**pin_roles_without_policy,
                                                "eval": [fpr("eval")]}.items())  # fmt: skip
    (world["repo"].path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    from tests.key_roles_helpers import pin_roles

    pin_roles(world["repo"].path)
    body = verify(world)
    assert body["status"] == "invalid" and body["structure"][0].startswith("the case signer")
    assert pin  # the helper stays importable for the other tests


def test_governance_records_are_never_released():
    from opentine.repository import _holds

    assert any(_holds.GOVERNANCE in p for p, _what in _holds._NEVER_RELEASED)
