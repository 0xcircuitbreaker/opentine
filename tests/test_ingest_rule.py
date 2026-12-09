"""0.94: ingest scoring rules score every sampled unit; sampling cannot be steered."""

from __future__ import annotations

import pytest

from opentine import _ingest_holds, _ingest_policy, _ingest_rule, _ingest_rule_run
from opentine._ingest_policy import IngestError
from opentine.repository._holds import HoldError, holds_path, read_holds, release
from tests.ingest_rule_helpers import (  # noqa: F401
    AT,
    SEED,
    events,
    ingest,
    key,
    stream_repo,
    tine,
)
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


class _Fake:
    """A scorer stand-in: counts calls, scores by the share of ok events."""

    version, config = "jp1+sha256:" + "1" * 64, {}

    def __init__(self) -> None:
        self.seen: list[str] = []

    def batch(self, pairs):
        self.seen += [item["id"] for item, _ in pairs]
        return [sum(1 for e in out if e.get("ok")) / len(out) for _, out in pairs]


def _rule(repo, **kw) -> str:
    doc = _ingest_rule.build(repo, "quality", "live", "python:sc/okrate.py:score",
                             issued_at=AT, **kw)  # fmt: skip
    return _ingest_rule.record(repo, doc, key("policy"))


def _codes(report) -> set[str]:
    return {f["code"] for f in report["findings"] if f["level"] == "fail"}


def test_every_sampled_unit_is_scored_and_matches_the_signed_policy(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    batches = [ingest(repo, events(20, 3, start=20 * b), at=b) for b in range(3)]
    fake = _Fake()
    rows = _ingest_rule_run.run(repo, rule, key("runner"), at=AT, scorer_for=lambda _r: fake)
    assert [r["batch_seq"] for r in rows] == [0, 1, 2]
    policy = _ingest_policy.claim(
        _ingest_holds.read(
            repo, _ingest_holds.policies(repo, "live")[0], _ingest_policy.CONVENTION
        )["claim"]
    )
    # recompute the sample from the seed alone: the rule scored exactly those units
    wanted = set()
    for b, batch in enumerate(batches):
        for offset in range(batch["received"]):
            index = batch["first_index"] + offset
            if _ingest_policy.decide(policy, index, "step") is None:
                wanted.add(f"r{20 * b + offset // 3}")
    assert set(fake.seen) == wanted and len(fake.seen) == len(wanted)
    report = _ingest_rule_run.verify(repo, rule)
    assert report["ok"] and report["scored"] == 3 and report["pending"] == 0, report
    assert (
        _ingest_rule_run.run(repo, rule, key("runner"), at=AT, scorer_for=lambda _r: fake) == []
    )  # nothing pending


def test_a_rule_cannot_carry_its_own_sampling_or_come_from_an_optimizer(stream_repo):  # noqa: F811
    repo = stream_repo
    doc = _ingest_rule.build(repo, "q", "live", "python:sc/okrate.py:score", issued_at=AT)
    for extra in ({"rate": 0.01}, {"seed": SEED}, {"include": ["r1"]}):
        with pytest.raises(IngestError, match="not an opentine.ingest-rule/1"):
            _ingest_rule.claim({**doc, **extra})
    for signer in ("optimizer", "stranger", "runner"):
        with pytest.raises(IngestError, match="ingest.rule-"):
            _ingest_rule.record(repo, doc, key(signer))
    rule = _ingest_rule.record(repo, doc, key("policy"))
    with pytest.raises(HoldError, match="never released"):
        release(repo, rule)
    ingest(repo, events(4, 2))
    with pytest.raises(IngestError, match="ingest.rule-verdict-optimizer-key"):
        _ingest_rule_run.run(repo, rule, key("optimizer"), at=AT, scorer_for=lambda _r: _Fake())


def _forge(repo, rule, batch, *, signer="runner", drop=0, seq=None, score=1.0):
    """A verdict written by hand (the steering adversary), leaving out *drop* units."""
    row = _ingest_holds.read(repo, batch["id"], "opentine.ingest-batch/1")
    found = _ingest_rule.units(row["claim"])
    runs = [{"run": u, "indices": [i for i, _ in r], "score": score} for u, r in found.items()]
    kept = dict(list(found.items())[drop:])
    claim = {"convention": _ingest_rule.VERDICT, "rule": rule,
             "rule_digest": _ingest_rule.digest(_ingest_rule.read(repo, rule)["claim"]),
             "stream": "live", "batch": batch["id"],
             "batch_seq": batch["seq"] if seq is None else seq,
             "policy_digest": batch["policy_digest"],
             "units_digest": _ingest_rule.unit_digest(kept),
             "scorer": {"version": "x", "closure": None}, "runs": runs[drop:], "mean": score,
             "previous": None, "at": AT}  # fmt: skip
    return _ingest_holds.write(repo, row["target"], claim, key(signer), previous=None,
                               signed_at=AT)  # fmt: skip


def test_a_verdict_that_leaves_out_sampled_units_is_steered(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    batch = ingest(repo, events(10, 2))
    _forge(repo, rule, batch, drop=2)
    assert "ingest.rule-steered" in _codes(_ingest_rule_run.verify(repo, rule))


def test_rescoring_a_batch_skipping_one_or_an_optimizer_verdict_all_fail(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    first, second, _third = (ingest(repo, events(6, 2, start=6 * b), at=b) for b in range(3))
    _forge(repo, rule, second)  # batch 0 is skipped: a gap, not "pending"
    codes = _codes(_ingest_rule_run.verify(repo, rule))
    assert "ingest.rule-gap" in codes and "ingest.rule-steered" not in codes
    _forge(repo, rule, first, signer="optimizer")
    assert "ingest.rule-verdict-role" in _codes(_ingest_rule_run.verify(repo, rule))
    oid = _forge(repo, rule, second, score=0.0)  # a cherry-picked rerun of one batch
    rows = read_holds(holds_path(repo))
    assert all(r["oid"] != oid for r in rows)  # never held, still found in the store
    assert "ingest.rule-duplicate" in _codes(_ingest_rule_run.verify(repo, rule))


def test_a_policy_switch_stops_the_rule_rather_than_score_another_sample(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    ingest(repo, events(4, 2))
    doc = _ingest_policy.build("live", capture=[], drop=[], rate=1.0, seed=SEED,
                               issued_at="2027-02-01T00:00:00Z")  # fmt: skip
    _ingest_policy.record(repo, doc, key("policy"))
    ingest(repo, events(4, 2, start=4), at=1)
    fake = _Fake()
    with pytest.raises(IngestError, match="ingest.rule-policy"):
        _ingest_rule_run.run(repo, rule, key("runner"), at=AT, scorer_for=lambda _r: fake)
    report = _ingest_rule_run.verify(repo, rule)
    assert report["scored"] == 1 and report["pending"] == 1


def test_the_cli_runs_the_isolated_scorer_and_pins_its_closure(stream_repo, capsys, tmp_path):  # noqa: F811
    repo = stream_repo
    base = ("--repo", str(repo.path.parent), "--json")
    code, body = tine(capsys, "ingest", "rule", "add", "quality", "--stream", "live",
                      "--scorer", "python:sc/okrate.py:score", "--from-start",
                      "--key", str(tmp_path / "policy.key"), *base)  # fmt: skip
    assert code == 0, body
    rule = body["rule"]["id"]
    ingest(repo, events(6, 2))
    code, body = tine(capsys, "ingest", "rule", "run", rule, "--key",
                      str(tmp_path / "runner.key"), *base)  # fmt: skip
    assert code == 0 and len(body["verdicts"]) == 1, body
    verdict = _ingest_rule.verdicts(repo, rule)[0]["claim"]
    assert verdict["scorer"]["closure"].startswith("sha256:") and verdict["mean"] == 1.0
    code, body = tine(capsys, "ingest", "rule", "verify", rule, *base)
    assert code == 0 and body["report"]["ok"], body
    code, body = tine(capsys, "ingest", "rule", "list", *base)
    assert [r["id"] for r in body["rules"]] == [rule]
    code, body = tine(capsys, "ingest", "rule", "add", "pinned", "--stream", "live",
                      "--scorer", "python:sc/okrate.py:score", "--from-start",
                      "--closure", "sha256:" + "0" * 64,
                      "--key", str(tmp_path / "policy.key"), *base)  # fmt: skip
    code, body = tine(capsys, "ingest", "rule", "run", body["rule"]["id"], "--key",
                      str(tmp_path / "runner.key"), *base)  # fmt: skip
    assert code != 0 and "closure-mismatch" in body["error"]["message"]
