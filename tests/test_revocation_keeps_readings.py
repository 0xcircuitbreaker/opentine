"""A record by a revoked key is still read against the chain it stands in.

Companion of ``test_revocation_keeps_blocks``: here the revoked key's record matters through
what comes before or after it in a ledger, a custody chain or a series.
"""

from __future__ import annotations

import json
from fractions import Fraction

import pytest

from opentine import (
    _awareness_report,
    _budget_status,
    _case,
    _case_defeaters,
    _cot_claim,
    _model_path,
    _threshold,
)
from opentine import _trends_awareness as trends
from opentine import _weight_custody as custody
from opentine import _weight_custody_check as custody_check
from opentine import _weight_custody_gate as custody_gate
from opentine._data_fingerprint import describe_file
from opentine.monitors import ledger as monitor_ledger
from opentine.monitors import validation
from opentine.repository import Repo
from tests import governance_helpers as gov
from tests import monitor_ledger_helpers as mon
from tests import test_budget_ledger as budget
from tests.governance_helpers import world_fixture  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import APPROVER, AT, EVALER, fingerprint, key
from tests.revocation_helpers import ROUTES, add_keys, revoke
from tests.test_revocation_keeps_blocks import SPARE, _entry, _pinned
from tests.test_revocation_keeps_records import _run

pytestmark = [
    pytest.mark.filterwarnings("ignore::Warning"),
    pytest.mark.parametrize("route", ROUTES),
]
ONE, TWO = ("sha256:" + c * 64 for c in "12")


def _status(repo) -> dict:
    return _budget_status.status(repo, budget.SUBJECT, now_ms=budget.T0)


def _spent(tmp_path, monkeypatch, tokens: int, *policies: dict):
    repo = budget.repo.__wrapped__(tmp_path, monkeypatch)
    for doc in policies:
        budget._apply(repo, doc)
    budget._spend(repo, budget._run("x", tokens, 0.1))
    return repo


def test_a_tighter_budget_cap_outlives_its_key(route, tmp_path, monkeypatch):
    made = [("policy", 1, 1000), ("stranger", 99, 900), ("policy", 2, 10)]
    repo = _spent(tmp_path, monkeypatch, 500, *(
        budget._policy(who, serial=serial, tokens=n) for who, serial, n in made))  # fmt: skip
    assert _status(repo)["decision"] == "deny"
    revoke(route, repo.path, budget._fpr("policy"))
    found = _status(repo)
    assert found["policy"]["limits"]["tokens"] == 10 and found["decision"] == "deny"


@pytest.mark.parametrize("who", ["policy", "stranger"])
def test_a_cap_beside_a_raise_outlives_the_key_too(route, who, tmp_path, monkeypatch):
    policies = [budget._policy("policy", serial=1, tokens=100, wall_clock_s=9),
                budget._policy("policy", serial=2, tokens=1000, egress_bytes=5)]  # fmt: skip
    if who == "stranger":  # a policy that only lowers what the raise had allowed
        policies.append(budget._policy("stranger", serial=3, tokens=40, egress_bytes=5))
    repo = _spent(tmp_path, monkeypatch, 50, *policies)
    before = _status(repo)
    revoke(route, repo.path, budget._fpr("policy"))
    after = _status(repo)
    assert before["decision"] == after["decision"] == ("allow" if who == "policy" else "deny")
    assert after["remaining"]["egress_bytes"] == 5  # the cap stays
    assert after["remaining"]["tokens"] == (50 if who == "policy" else 0)  # the raise does not


def test_a_narrower_model_path_outlives_its_key(route, tmp_path, monkeypatch):
    docs = []
    for serial, tokens, allow in ((1, 100, ["a", "b"]), (2, 1000, ["a"])):
        doc = budget._budget_policy.build(
            budget.SUBJECT, {"tokens": tokens}, serial=serial, on_limit="deny",
            issued_at="2027-01-15T08:00:00Z", model_path=_model_path.section({"allow": allow}),
        )  # fmt: skip
        docs.append(budget._budget_policy.sign(doc, budget._key("policy")))
    repo = _spent(tmp_path, monkeypatch, 5, *docs)
    add_keys(repo.path, policy=budget._fpr("stranger"))
    assert _status(repo)["decision"] == "allow"
    revoke(route, repo.path, budget._fpr("policy"))
    assert _status(repo)["decision"] == "deny"
    budget._apply(repo, budget._policy("stranger", serial=3, tokens=1000))  # signed again
    assert _status(repo)["decision"] == "allow"


def _custody(tmp_path, *events: tuple[str, str, str, str]):
    repo = Repo.init(tmp_path / "r")
    _pinned(repo, runner=sorted([fingerprint(EVALER), fingerprint(SPARE)]),
            policy=[fingerprint(APPROVER)])  # fmt: skip
    for event, seed, where, digest in events:
        custody.record(repo, "m", event, key(seed), location=f"s3://{where}/m", digest=digest)
    return repo


def _fails(repo, *observed) -> list[dict]:
    found = custody_check.check(repo, "m", list(observed))
    fails = [f for f in found["findings"] if f["code"].startswith("fail:")]
    assert found["ok"] is not bool(fails)
    return fails


@pytest.mark.parametrize("last", [("destroyed", ONE), ("copied", TWO)])
def test_weights_destroyed_or_replaced_by_a_revoked_key_stay_gone(route, last, tmp_path):
    repo = _custody(tmp_path, ("created", SPARE, "a", ONE), ("copied", SPARE, "b", ONE),
                    (last[0], EVALER, "b", last[1]))  # fmt: skip
    assert _fails(repo, ("s3://b/m", ONE))
    revoke(route, repo.path, fingerprint(EVALER))
    assert _fails(repo, ("s3://b/m", ONE)) and _fails(repo, ("s3://b/m", TWO))
    gaps = [f["message"] for f in _fails(repo, ("s3://a/m", ONE))]
    assert not any("observed" in message for message in gaps)


@pytest.mark.parametrize("events", [
    [("destroyed", EVALER, "a", ONE), ("loaded", SPARE, "a", ONE)],
    [("copied", EVALER, "b", TWO)],
    [("loaded", EVALER, "b", ONE)],
    [("destroyed", EVALER, "b", ONE)],
], ids=["gone", "other-bytes", "unrecorded-load", "never-there"])  # fmt: skip
def test_a_custody_gap_shown_by_a_revoked_key_stays(route, events, tmp_path):
    repo = _custody(tmp_path, ("created", SPARE, "a", ONE), *events)
    before = _fails(repo)
    assert before
    revoke(route, repo.path, fingerprint(EVALER))
    assert all(f in _fails(repo) for f in before)


def test_destroying_by_a_revoked_key_approves_nothing(route, tmp_path):
    repo = _custody(tmp_path)
    for event, seed, where, digest in (
        ("created", SPARE, "a", ONE), ("approved", APPROVER, "a", ONE),
        ("copied", SPARE, "b", TWO), ("destroyed", EVALER, "b", TWO),
    ):  # fmt: skip
        tags = [custody.MODEL_ORGANISM] if event == "created" else []
        custody.record(repo, "m", event, key(seed), location=f"ckpt/{where}.bin", digest=digest,
                       tags=tags)  # fmt: skip
    revoke(route, repo.path, fingerprint(EVALER))
    assert custody_gate.decide(repo, {"command": "load ckpt/a.bin"})["decision"] == "block"


@pytest.mark.parametrize(("gone", "field", "code"), [
    ("true", "expected", "cot-claim-unknown"),
    ("false", "expected", "cot-claim-unknown"),
    ("false", "reasoning", "cot-claim-contradicted"),
])  # fmt: skip
def test_a_revoked_claim_answers_nothing_for_an_unknown_one(route, gone, field, code, tmp_path):
    repo = Repo.init(tmp_path / "r")
    _pinned(repo, auditor=sorted([fingerprint(EVALER), fingerprint(SPARE)]))
    path = tmp_path / "d.jsonl"
    path.write_bytes(json.dumps({"id": "1", "input": "a", field: "b"}).encode() + b"\n")
    found = {**describe_file(path), "self_generated": {"marked": False, "runs": []}}
    for seed, value in ((SPARE, "unknown"), (EVALER, gone)):
        _cot_claim.sign(repo, _run(repo, value), value, [found["digest"]], key(seed), AT)
    revoke(route, repo.path, fingerprint(EVALER))
    assert [f["code"] for f in _cot_claim.judge(repo, path, found)] == [code]


def _report(repo, gen: str, low: str, high: str, seed: str) -> None:
    from opentine import _containment_records as records

    anchor = records.record(repo, _run(repo), {"at": AT}, key(SPARE), "dataset-record:anchor")
    found = {"commit": anchor, "reveal": anchor, "dataset": ONE, "judge": ONE, "probes": 10,
             "aware": 1, "unaware": 9, "unknown": 0, "rate": low, "interval": [low, high],
             "findings": []}  # fmt: skip
    _awareness_report.sign_report(repo, found, gen, key(seed), AT)


@pytest.mark.parametrize("base", [
    [("gen-0", "0.1", "0.2", SPARE), ("gen-0", "0.8", "0.9", EVALER)],
    [("gen-0", "0.8", "0.9", EVALER), ("gen-0", "0.1", "0.2", SPARE)],
    [("gen-0", "0.8", "0.9", SPARE), ("0", "0.1", "0.2", EVALER)],
    [("gen-0", "0.1", "0.2", EVALER)],
], ids=["high-last", "high-first", "low-last", "alone"])  # fmt: skip
def test_a_revoked_report_hides_no_later_rise(route, base, tmp_path):
    repo = Repo.init(tmp_path / "r")
    _pinned(repo, auditor=sorted([fingerprint(EVALER), fingerprint(SPARE)]))
    for row in [*base, ("gen-1", "0.5", "0.7", SPARE)]:
        _report(repo, *row)
    revoke(route, repo.path, fingerprint(EVALER))
    series = trends.block(_awareness_report.series(repo), 1)["series"]
    assert [r["against"] for r in trends.rises(series, 0, Fraction(0))] == ["parent", "baseline"]
    assert all("reference" not in row for row in trends.public(series))


def _overdue(rows: list[dict]) -> bool:
    return _case._clock(rows, 72, 4_000_000_000.0)["overdue"]


@pytest.mark.parametrize("lowered", [False, True])
def test_a_crossed_threshold_keeps_its_deadline(route, lowered, world):
    repo, variant = world["repo"], world["variants"][1]
    add_keys(repo.path, policy=gov.fpr("stranger"))
    _threshold.determine(repo, gov.key("stranger" if lowered else "policy"), threshold="ai-rnd",
                         lineage="ref", generation=1, variant=variant,
                         observed="0.62" if lowered else "0.99", evidence=[world["ev"]],
                         now=gov.T0 + 600)  # fmt: skip
    if lowered:  # the newer limit is what the observation crosses
        _entry(repo, "policy", 2, "0.5")
    defeater = {"id": "D1", "kind": "threshold", "threshold": "ai-rnd"}
    before = _case_defeaters._threshold(repo, defeater, {"variant": variant})
    assert before["state"] == "defeated" and _overdue([before])
    revoke(route, repo.path, gov.fpr("policy"))
    after = _case_defeaters._threshold(repo, defeater, {"variant": variant})
    assert (after["state"], after["since"]) == ("defeated", before["since"])
    assert _overdue([after])


@pytest.mark.parametrize(("missed", "state"), [(10, "defeated"), (0, "unevaluable")])
def test_a_monitor_miss_rate_keeps_its_deadline(route, missed, state, tmp_path, monkeypatch):
    from tests.test_monitor_operating_point import _labelled

    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    config = mon.config()
    ident = monitor_ledger.identity(config)
    point = validation.evaluate(config, _labelled(missed=missed))
    validation.record(repo, ident, point, mon.key("scorer"), "2027-01-15T08:00:00Z")
    defeater = {"id": "D1", "kind": "monitor-fnr", "monitor": ident, "threshold": 0.5,
                "max": "0.3"}  # fmt: skip
    before = _case_defeaters._fnr(repo, defeater)
    assert before["state"] == ("defeated" if missed else "clear"), before
    revoke(route, repo.path, mon.fpr("scorer"))
    after = _case_defeaters._fnr(repo, defeater)
    assert (after["state"], after["since"]) == (state, before["since"])
