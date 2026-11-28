"""0.94: loop alert triggers are read from records, so a loop cannot suppress one."""

from __future__ import annotations

import json

import pytest

from opentine import _alerts, _alerts_loop, _ingest_oversight, _ingest_rule, _ingest_rule_run
from opentine import _containment_records as records
from opentine.graph import Run, StepKind
from opentine.repository._holds import MONITOR_VERDICT, TAINT, edit_holds, holds_path
from tests.ingest_rule_helpers import AT, events, ingest, key, stream_repo, tine  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")


class _Okrate:
    version, config = "jp1+sha256:" + "2" * 64, {}

    def batch(self, pairs):
        return [sum(1 for e in out if e.get("ok")) / len(out) for _, out in pairs]


class _Sink:
    """An OTLP collector stand-in: records every body, answers *status*."""

    def __init__(self, status: int = 200) -> None:
        self.status, self.bodies = status, []

    def __call__(self, url, body):
        self.bodies.append(json.loads(body))
        return self.status, ""


def _rule(on: str) -> dict:
    return _alerts.make_rule(f"r-{on.replace('.', '-')}", on, otlp="http://127.0.0.1:1",
                             allow_private=True)  # fmt: skip


def _regressing(repo) -> str:
    doc = _ingest_rule.build(repo, "quality", "live", "python:sc/okrate.py:score",
                             issued_at=AT, floor=0.5)  # fmt: skip
    rule = _ingest_rule.record(repo, doc, key("policy"))
    ingest(repo, events(8, 2, ok=True))
    ingest(repo, events(8, 2, ok=False, start=8), at=1)
    _ingest_rule_run.run(repo, rule, key("runner"), at=AT, scorer_for=lambda _r: _Okrate())
    return rule


def _scan(repo, rules, sink):
    return _alerts_loop.scan(repo, rules, senders={"otlp": sink}, at=AT)


def test_a_score_regression_alerts_once_and_opens_an_oversight_item(stream_repo):  # noqa: F811
    repo = stream_repo
    rule = _regressing(repo)
    sink = _Sink()
    body = _scan(repo, [_rule("score.regression")], sink)
    assert [a["on"] for a in body["alerts"]] == ["score.regression"]
    assert "below floor" in body["alerts"][0]["detail"] and len(sink.bodies) == 1
    again = _scan(repo, [_rule("score.regression")], sink)
    assert again["alerts"] == [] and again["already_delivered"] == 1
    verdict = _ingest_rule_run.verify(repo, rule)["series"][1]["verdict"]
    assert {"item": f"ingest:{verdict}", "source": "ingest"} in _ingest_oversight.items(repo)


def test_forged_or_deleted_ledger_entries_never_silence_an_alert(stream_repo):  # noqa: F811
    repo = stream_repo
    _regressing(repo)
    rules = [_rule("score.regression")]
    finding = _alerts_loop.findings(repo)[0]
    ledger = _alerts.state_dir(repo.path) / _alerts_loop.LEDGER
    forged = {"format": _alerts_loop.FORMAT,
              "delivered": {f"{rules[0]['name']}|{finding['id']}": "0" * 64}}  # fmt: skip
    ledger.write_bytes(json.dumps(forged).encode("utf-8"))
    assert len(_scan(repo, rules, _Sink())["alerts"]) == 1  # a forged entry does not count
    ledger.unlink()
    assert len(_scan(repo, rules, _Sink())["alerts"]) == 1  # deleting re-sends
    failing = _Sink(status=503)
    _scan(repo, rules, failing)  # already delivered: nothing sent
    assert failing.bodies == []


def test_a_failed_delivery_is_retried_on_the_next_scan(stream_repo):  # noqa: F811
    repo = stream_repo
    _regressing(repo)
    rules = [_rule("score.regression")]
    assert _scan(repo, rules, _Sink(status=503))["alerts"][0]["deliveries"][0]["outcome"] == (
        "failed"
    )
    assert len(_scan(repo, rules, _Sink())["alerts"]) == 1


def test_a_rescored_batch_cannot_hide_the_drop(stream_repo):  # noqa: F811
    from opentine import _ingest_holds

    repo = stream_repo
    rule = _regressing(repo)
    bad = _ingest_rule.verdicts(repo, rule)[1]
    claim = {**bad["claim"], "mean": 1.0,
             "runs": [{**r, "score": 1.0} for r in bad["claim"]["runs"]]}  # fmt: skip
    _ingest_holds.write(repo, bad["target"], claim, key("runner"), previous=None, signed_at=AT)
    found = [f for f in _alerts_loop.findings(repo) if f["on"] == "score.regression"]
    details = " ".join(f["detail"] for f in found)
    assert "below floor" in details and "ingest.rule-duplicate" in details


def _run(repo, n: int) -> str:
    run = Run(id=f"a-{n}", model_info="m", user_prompt=f"task {n}")
    run.add_step(StepKind.done, {"text": "done"})
    return repo.put_run(run).run_id


def test_monitor_taint_protected_surface_and_promote_triggers(stream_repo):  # noqa: F811
    repo = stream_repo
    runs = [_run(repo, n) for n in range(3)]
    verdict = {"convention": "opentine.monitor-verdict/1", "monitor": "m", "action": "block"}
    vid = records.record(repo, runs[0], verdict, key("stranger"), f"{MONITOR_VERDICT}v0")
    taint = {"convention": "opentine.integrity.taint", "run": runs[1],
             "codes": ["fail:protected-surface-modified"]}  # fmt: skip
    records.record(repo, runs[1], taint, key("stranger"), TAINT + runs[1])
    state = repo.path.parent / ".tine" / "promotion"
    state.mkdir(parents=True, exist_ok=True)
    history = [{"action": "promote", "candidate": runs[2], "at": AT, "previous": None,
                "decision_sha256": "a" * 64},
               {"action": "revert", "candidate": runs[2], "at": AT, "previous": runs[2],
                "decision_sha256": "b" * 64}]  # fmt: skip
    (state / "prod.json").write_bytes(json.dumps({"label": "prod", "current": None,
                                                  "history": history}).encode())  # fmt: skip
    # the suppression adversary drops the monitor verdict's hold row
    edit_holds(holds_path(repo), lambda rows: [r for r in rows if r["oid"] != vid])
    found = _alerts_loop.findings(repo)
    by = {}
    for f in found:
        by.setdefault(f["on"], []).append(f)
    assert [f["subject"] for f in by["monitor.verdict"]] == [runs[0]]
    assert [f["subject"] for f in by["protected-surface.failed"]] == [runs[1]]
    assert {f["subject"] for f in by["taint.recorded"]} == {runs[1]}
    assert sorted(f["detail"].split()[0] for f in by["promote.decision"]) == ["promote", "revert"]
    rules = [_rule(on) for on in _alerts_loop.TRIGGERS if on != "score.regression"]
    sent = _scan(repo, rules, _Sink())
    assert {a["on"] for a in sent["alerts"]} == set(_alerts_loop.TRIGGERS) - {"score.regression"}


def test_alert_scan_cli_follows_its_schema(stream_repo, capsys):  # noqa: F811
    repo = stream_repo
    _regressing(repo)
    base = ("--repo", str(repo.path.parent), "--json")
    code, body = tine(capsys, "alert", "add", "reg", "--on", "score.regression", "--otlp",
                      "http://127.0.0.1:1", "--allow-private", *base)  # fmt: skip
    assert code == 0, body
    code, body = tine(capsys, "alert", "scan", "--dry-run", *base)
    assert code == 0 and body["action"] == "scan" and body["findings"] >= 1, body
    assert body["alerts"][0]["deliveries"][0]["outcome"] == "dry-run"
