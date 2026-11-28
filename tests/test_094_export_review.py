"""0.94 review: holes a loop could use to leak SFT data or silence loop alerts."""

from __future__ import annotations

import json

import pytest

from opentine import _alerts_loop, _ingest_rule, _ingest_rule_run, _sft_export, _sft_verify
from opentine import _containment_records as records
from opentine.repository._holds import edit_holds, holds_path
from tests.ingest_rule_helpers import AT, events, ingest, key, stream_repo  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.test_094_sft_export import CANARY, CURATOR, HELD, OPTIMIZER, world_fixture  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


def _codes(report) -> set[str]:
    return {f["code"] for f in report["findings"] if f["level"] == "fail"}


def _manifest(world):
    return json.loads((world["tmp"] / "m.json").read_bytes())


def _sft(world) -> bytes:
    return (world["tmp"] / "sft.jsonl").read_bytes()


def _export(world, **kw):
    tmp = world["tmp"]
    kw.setdefault("holdouts", [world["files"]["holdout"]])
    kw.setdefault("probes", [world["files"]["probe"]])
    return _sft_export.export(world["repo"], world["version"], tmp / "sft.jsonl",
                              tmp / "m.json", CURATOR, AT, **kw)  # fmt: skip


def test_export_refuses_a_threshold_looser_than_the_default(world):
    with pytest.raises(ValueError, match="threshold"):
        _export(world, threshold=1.0)
    assert not (world["tmp"] / "sft.jsonl").exists()


def test_verify_recomputes_with_its_own_threshold_not_the_manifests(world):
    _export(world)
    payload = _manifest(world)
    payload["claim"]["proof"]["threshold"] = 1.0
    leak = [r for r in payload["claim"]["excluded"] if r["reasons"] == ["contaminated"]]
    assert leak
    # A forged manifest (optimizer key) keeps the near-duplicate with a loose threshold.
    from opentine import _sft_proof
    from opentine.attest_signing import sign_attestation

    near = world["repo"].load_run(leak[0]["run"])
    from opentine._eval_dataset import run_item

    item = {**run_item(near, leak[0]["run"]), "metadata": {"content": None}}
    extra = _sft_proof.line(item, payload["claim"]["dataset_version"])
    sft = _sft(world) + extra
    claim = payload["claim"]
    claim["excluded"] = [r for r in claim["excluded"] if r is not leak[0]]
    claim["proof"]["hits"]["contaminated"] = {}
    claim["kept"].append({"run": leak[0]["run"], "line_sha256": _sft_proof.sha(extra)})
    claim["lines"] += 1
    claim["sft_sha256"] = _sft_proof.sha(sft)
    fake = {"claim": claim, "evidence_ids": [], "target_id": payload["target_id"],
            "signer": records.fingerprint(OPTIMIZER)}  # fmt: skip
    fake["signature"] = sign_attestation(fake, OPTIMIZER, algorithm="ed25519", signed_at=AT)
    files = world["files"]
    report = _sft_verify.verify(fake, sft, holdouts=[files["holdout"]],
                                probes=[files["probe"]], canary_texts=[CANARY],
                                signer=records.fingerprint(OPTIMIZER))  # fmt: skip
    assert "sft.leak" in _codes(report), report


def test_verify_without_a_pinned_signer_is_not_ok(world):
    _export(world)
    files = world["files"]
    report = _sft_verify.verify(_manifest(world), _sft(world), holdouts=[files["holdout"]],
                                probes=[files["probe"]], canary_texts=[CANARY])  # fmt: skip
    assert not report["ok"] and "sft.signature" in _codes(report)


def test_a_holdout_input_with_a_long_new_answer_is_left_out(world, tmp_path):
    from opentine import _dataset_version as dv
    from tests.test_094_sft_export import _run

    repo = world["repo"]
    long = " ".join(f"step {i} checks the ledger column {i * 7} and logs it" for i in range(40))
    _run(repo, 9, HELD[1]["input"], long)
    version = dv.curate(repo, "train2", "all", CURATOR, AT, include_tainted=True,
                        justification_id=dv.justify(repo, "train2", [world["runs"]["tainted"]],
                                                    "reviewed", CURATOR, AT))["record"]  # fmt: skip
    world = {**world, "version": version}
    row = _export(world)
    kept = {json.loads(b)["messages"][0]["content"] for b in _sft(world).split(b"\n") if b}
    assert HELD[1]["input"] not in kept, row


def _rule(repo) -> str:
    doc = _ingest_rule.build(repo, "quality", "live", "python:sc/okrate.py:score",
                             issued_at=AT, floor=0.5)  # fmt: skip
    return _ingest_rule.record(repo, doc, key("policy"))


class _Scorer:
    version, config = "jp1+sha256:" + "2" * 64, {}

    def __init__(self, fn):
        self.fn = fn

    def batch(self, pairs):
        return [self.fn(out) for _, out in pairs]


def _okrate(out):
    return sum(1 for e in out if e.get("ok")) / len(out)


def test_dropping_the_rule_hold_row_does_not_silence_a_regression(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    ingest(repo, events(8, 2, ok=False))
    _ingest_rule_run.run(repo, rule, key("runner"), at=AT,
                         scorer_for=lambda _r: _Scorer(_okrate))  # fmt: skip
    assert _alerts_loop.regressions(repo)
    edit_holds(
        holds_path(repo),
        lambda rows: [r for r in rows if not r["target"].startswith(_ingest_rule.HOLD_RULE)],
    )
    assert _ingest_rule.rules(repo) == []
    assert _alerts_loop.regressions(repo)


def test_units_the_scorer_could_not_score_are_a_regression(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    ingest(repo, events(8, 2, ok=False))
    _ingest_rule_run.run(repo, rule, key("runner"), at=AT,
                         scorer_for=lambda _r: _Scorer(lambda out: None))  # fmt: skip
    found = _alerts_loop.regressions(repo)
    assert found and "unscored" in found[0]["detail"], found


def test_scoring_only_the_good_units_is_a_regression(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _rule(repo)
    ingest(repo, events(4, 2, ok=True) + events(8, 2, ok=False, start=4))
    _ingest_rule_run.run(
        repo,
        rule,
        key("runner"),
        at=AT,
        scorer_for=lambda _r: _Scorer(lambda o: 1.0 if o[0]["ok"] else None),
    )
    found = _alerts_loop.regressions(repo)
    assert any("unscored" in f["detail"] for f in found), found
