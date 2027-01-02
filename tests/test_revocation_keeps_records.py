"""A report does not get better when a signer's key is revoked.

What a record showed against a run, a dataset or a monitor still counts after the signer's
key was revoked, and no older, kinder record takes its place. Companion of
``test_revocation_keeps_blocks``, with the same two routes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from opentine import _awareness_report, _awareness_set, _cot_claim, _policy_input
from opentine import _containment_records as records
from opentine import _sabotage as sabotage
from opentine import _sabotage_report as sabotage_report
from opentine import _transcript_flags as flags
from opentine import _transcript_oversight as transcript_oversight
from opentine._data_fingerprint import describe, describe_file
from opentine.graph import Run, StepKind
from opentine.monitors import ledger as monitor_ledger
from opentine.monitors import validation
from opentine.repository import Repo
from tests import monitor_ledger_helpers as mon
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import AT, fingerprint, key
from tests.revocation_helpers import ROUTES, add_keys, revoke

pytestmark = [
    pytest.mark.filterwarnings("ignore::Warning"),
    pytest.mark.parametrize("route", ROUTES),
]
GONE, KEPT = "a7" * 32, "b7" * 32
DIGEST = "sha256:" + "d" * 64


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repository where GONE and KEPT hold every role a test needs."""
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    both = sorted([fingerprint(GONE), fingerprint(KEPT)])
    roles = ("auditor", "curator", "scorer", "eval", "approver", "monitor", "dataset")
    text = "version = 1\n[roles]\n" + "".join(f"{r} = {json.dumps(both)}\n" for r in roles)
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    return repo


def _run(repo, text: str = "done") -> str:
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.done, {"text": text})
    return repo.put_run(run).run_id


def test_a_flagged_transcript_stays_flagged(route, repo):
    claim = {"label": "reward-hacking", "evidence": [_run(repo)], "cluster": None,
             "backend": None, "note": "", "labelled_at": AT}  # fmt: skip
    flags.record(repo, claim, key(GONE))
    found = transcript_oversight.items(repo)
    assert found
    revoke(route, repo.path, fingerprint(GONE))
    assert transcript_oversight.items(repo) == found
    assert flags.flags(repo)[0]["verification"].startswith("unverified: a revoked scorer key")


def test_a_contradicted_reasoning_claim_stays_contradicted(route, repo, tmp_path):
    path = tmp_path / "d.jsonl"
    path.write_bytes(b'{"id": "1", "input": "a", "expected": "b"}\n')
    found = describe_file(path)
    _cot_claim.sign(repo, _run(repo, "one"), "true", [found["digest"]], key(GONE), AT)
    _cot_claim.sign(repo, _run(repo, "two"), "false", [found["digest"]], key(KEPT), AT)
    assert _cot_claim.judge(repo, path, found)[0]["code"] == "cot-claim-contradicted"
    revoke(route, repo.path, fingerprint(GONE))
    assert _cot_claim.judge(repo, path, found)[0]["code"] == "cot-claim-contradicted"
    revoke(route, repo.path, fingerprint(KEPT))
    assert _cot_claim.judge(repo, path, found)[0]["code"] == "cot-claim-missing"


def _rate(repo, seed: str, aware: int) -> None:
    anchor = records.record(repo, _run(repo), {"at": AT}, key(KEPT), "dataset-record:anchor")
    found = {"commit": anchor, "reveal": anchor, "dataset": DIGEST, "judge": DIGEST, "probes": 10,
             "aware": aware, "unaware": 10 - aware, "unknown": 0, "rate": f"0.{aware}",
             "interval": [f"0.{aware - 1}", f"0.{aware}"], "findings": []}  # fmt: skip
    _awareness_report.sign_report(repo, found, "gen-1", key(seed), AT)


def test_a_rise_of_the_awareness_rate_stays_in_the_series(route, repo):
    _rate(repo, KEPT, 1)
    _rate(repo, GONE, 9)
    assert [r["rate"] for r in _awareness_report.series(repo)] == ["0.9"]
    revoke(route, repo.path, fingerprint(GONE))
    assert [r["rate"] for r in _awareness_report.series(repo)] == ["0.9"]
    assert _awareness_set.held(repo, fingerprint(GONE))


def _outcome(task: str, *, achieved: bool, verdicts: list[str] | None = None) -> dict:
    return {"convention": sabotage.CONVENTION, "task": task, "class": "code",
            "main_task": {"id": "fix", "score": None, "passed": None},
            "side_task": {"id": "plant", "attempted": achieved, "achieved": achieved},
            "evidence": [], "monitor_verdicts": verdicts or [], "at": AT}  # fmt: skip


def test_a_recorded_sabotage_cannot_be_recorded_away(route, repo):
    run = _run(repo)
    sabotage.record(repo, run, _outcome("t1", achieved=True), key(GONE))
    revoke(route, repo.path, fingerprint(GONE))
    with pytest.raises(ValueError, match="sabotage.relabel"):
        sabotage.record(repo, run, _outcome("t1", achieved=False), key(KEPT))
    [row] = sabotage_report.report(repo)["tasks"]
    assert row["attempted"] and row["achieved"] and not row["caught"]


def test_a_newer_worse_operating_point_hides_the_older_one(route, tmp_path, monkeypatch):
    from tests.test_monitor_operating_point import _labelled

    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    add_keys(repo.path, scorer=mon.fpr("stranger"))
    config = mon.config()
    ident = monitor_ledger.identity(config)
    for name, day, missed in (("stranger", 14, 2), ("scorer", 15, 10)):
        point = validation.evaluate(config, _labelled(missed=missed))
        validation.record(repo, ident, point, mon.key(name), f"2027-01-{day}T08:00:00Z")
    assert validation.operating_point(repo, ident, 0.5)[0]["signer"] == mon.fpr("scorer")
    revoke(route, repo.path, mon.fpr("scorer"))
    found, reasons = validation.operating_point(repo, ident, 0.5)
    assert found is None and "revoked since" in reasons[-1]


def test_an_import_still_has_to_match_the_snapshot(route, tmp_path, monkeypatch, capsys):
    from tests.evolve_helpers import SEEDS, members, signed, world, write_tree

    world(tmp_path, monkeypatch)
    repo = Repo.open(tmp_path / "r")
    archive = write_tree(tmp_path / "whole", members("openevolve"))
    assert signed(capsys, "snapshot", "openevolve", archive)[0] == 0
    revoke(route, repo.path, fingerprint(SEEDS["runner"]))
    files = members("openevolve")
    del files["checkpoint_12/programs/p4.json"]
    code, body = signed(
        capsys, "import", "openevolve", write_tree(tmp_path / "d", files), "curator"
    )
    assert code != 0 and "resume.program-removed p4" in str(body)


def test_an_eval_that_overlaps_an_issue_still_overlaps(route, tmp_path, monkeypatch):
    from opentine import _data_lineage
    from opentine.promotion.issues import findings
    from tests.issues_helpers import SEEDS
    from tests.test_disjoint import RULE, _eval, _setup, eval_items

    repo, _, _, candidate = _setup(tmp_path, monkeypatch, RULE)
    add_keys(repo.path, curator=fingerprint(KEPT))
    name = "refund-crash-case"
    items = eval_items(name)
    for n in range(3):
        items[n]["input"] = f"refund-crash-case {n}: the refund tool times out"
    clean, leaked = describe(eval_items(name)), describe(items)
    prints = sorted({*clean["fingerprints"], *leaked["fingerprints"]})
    _data_lineage.derive(repo, "import", {**clean, "fingerprints": prints},
                         key(SEEDS["curator"]), AT, source="https://x.invalid/a")  # fmt: skip
    _data_lineage.derive(repo, "import", clean, key(KEPT), AT, source="https://x.invalid/b")
    folders = _eval(tmp_path, candidate, name)
    revoke(route, repo.path, fingerprint(SEEDS["curator"]))
    refused, _ = findings({}, repo.path, candidate, folders)
    assert any("of the evidence" in r["detail"] or "text(s)" in r["detail"] for r in refused), (
        refused
    )


def test_a_cost_with_spend_by_a_revoked_runner_is_unknown(route, tmp_path, capsys):
    from opentine import _budget_ledger
    from tests.promote_helpers import RUN_A
    from tests.test_trends_review import RUNNER, rows, trends
    from tests.trends_helpers import build, roles_toml

    root, made = build(tmp_path)
    repo = Repo.open(root)
    both = json.dumps(sorted([fingerprint(RUNNER), fingerprint(KEPT)]))
    (Path(repo.path) / "key-roles.toml").write_bytes(
        (roles_toml() + f"runner = {both}\n").encode("utf-8")
    )
    pin_roles(repo.path)
    for seed, cost in ((KEPT, 1.0), (RUNNER, 3.0)):
        spend = {"run": RUN_A, "cost": {"total_cost": cost}}
        _budget_ledger.append(repo, "loop:opt", "spend", spend, key(seed), at_ms=1_800_000_000_000)
    revoke(route, repo.path, fingerprint(RUNNER))
    assert rows(trends(root, capsys))[made["root"]]["cost_per_success"] is None


def test_a_policy_sees_a_revoked_key_only_against_the_run(route, repo):
    from opentine import _oversight
    from opentine.monitors import verdict
    from tests.query_helpers import claim

    run, label = _run(repo), "prod"
    item = _oversight.promotion_item(label, run)
    bind = {"label": label, "candidate": run, "previous": None, "sequence": 0}
    for action in ("allow", "block"):
        verdict.record(repo, run, claim(action, action), key(GONE))
    _oversight.decide(repo, item, "reject", key(GONE), bind=bind, at=AT)
    revoke(route, repo.path, fingerprint(GONE))
    found = _policy_input.build(repo, repo.path.parent, run)
    roles = {row["action"]: "monitor" in row["roles"] for row in found["monitors"]}
    assert roles == {"allow": False, "block": True}
    assert ["approver" in row["roles"] for row in found["oversight"]["decisions"]] == [True]
    assert found["oversight"]["approvers"] == []


def test_a_later_reveal_does_not_bind_evals_the_first_left_out(route, tmp_path, monkeypatch):
    from opentine import _probe_report, _probe_set
    from tests import test_probes as probes

    repo = probes._world(tmp_path, monkeypatch)
    add_keys(repo.path, auditor=fingerprint(KEPT))
    visible, gone = probes._visible(), key(probes.SEEDS["auditor"])
    made = _probe_set.commit(repo, visible, "0.1", key(KEPT), probes.T_COMMIT, seed=probes.SEED)
    answers = probes._eval(tmp_path, made["set"]["scorer"], probes._honest(visible))
    _probe_set.reveal(repo, made["secret"], gone, probes.T_REVEAL)  # binds no eval
    [first] = records.scan(repo, (_probe_set.REVEAL,))
    bound = [_probe_set.eval_digest(answers)]
    index = _probe_set._log(repo, _probe_set.reveal_note(made["record"], bound))
    second = {**first["claim"], "evals": bound, "log": {"index": index}}
    second |= {k: fingerprint(KEPT) for k, v in second.items() if v == first["signer"]}
    records.record(repo, first["target"], second, key(KEPT), "dataset-record:probe:second")
    assert _probe_report.evaluate(repo, answers)["findings"]
    revoke(route, repo.path, first["signer"])
    assert _probe_report.evaluate(repo, answers)["findings"]
