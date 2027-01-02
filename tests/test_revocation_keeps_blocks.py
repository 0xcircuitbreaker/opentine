"""Revoking a key takes away what it granted and never what it blocked.

Each test signs something that restricts, revokes the signer in the owner's trust bundle
or on this machine, and expects the restriction to hold. ``test_revocation_keeps_records``
has the readers of reports and measurements.
"""

from __future__ import annotations

import json

import pytest

from opentine import _budget_status, _case_defeaters, _threshold
from opentine import _custody_quorum as quorum
from opentine import _tripwire_registry as registry
from opentine import _weight_custody as custody
from opentine import _weight_custody_gate as custody_gate
from opentine._key_roles_pin import blocking, granting
from opentine.promotion.pins import narrowed
from opentine.repository import Repo
from opentine.repository._holds import edit_holds, holds_path
from tests import governance_helpers as gov
from tests import monitor_ledger_helpers as mon
from tests import test_budget_ledger as budget
from tests import test_custody_quorum as cq
from tests.governance_helpers import world_fixture  # noqa: F401
from tests.key_roles_helpers import isolated_trust_config, pin_roles  # noqa: F401
from tests.promote_helpers import APPROVER, EVALER, RUN_B, fingerprint, key
from tests.revocation_helpers import ROUTES, add_keys, payload, revoke
from tests.test_promote import Room, _codes, _good
from tests.tripwire_helpers import wire

pytestmark = [
    pytest.mark.filterwarnings("ignore::Warning"),
    pytest.mark.parametrize("route", ROUTES),
]
SPARE = "9c" * 32


def _pinned(repo, **roles: list[str]) -> None:
    text = "version = 1\n[roles]\n" + "".join(f"{r} = {json.dumps(k)}\n" for r, k in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)


def test_the_two_key_sets(route, tmp_path):
    repo = Repo.init(tmp_path / "r")
    a, b, opt = (fingerprint(seed * 32) for seed in ("a1", "b1", "c1"))
    _pinned(repo, policy=sorted([a, b, opt]), stopper=[a], optimizer=[opt])
    revoke(route, repo.path, a, opt)
    assert granting(repo.path, "policy")[0] == {b}
    assert blocking(repo.path, "policy") == {a, b} and blocking(repo.path, "stopper") == {a}
    assert blocking(repo.path, "runner") == set() == blocking(None, "policy")
    (repo.path / "trust-bundle.note").write_bytes(b"not a note")
    assert blocking(repo.path, "policy") == set()


def test_a_delisted_hub_item_stays_off_the_index(route, tmp_path, monkeypatch, capsys):
    from tests.hub_helpers import a_run, build_index, fpr, hub, list_run, node

    monkeypatch.chdir(tmp_path)
    repo = node(tmp_path, "a", publishers=("pub", "pub2"))
    run = a_run(repo, "one")
    _, listed = list_run(capsys, repo, run)
    argv = ("--reason", "malware", "--key", "mod.key", "--repo", "a")
    assert hub(capsys, "delist", listed["digest"], *argv)[0] == 0

    def entries():
        code, body = build_index(capsys, repo)
        assert code == 0
        return body["entries"]

    assert entries() == 0
    revoke(route, repo.path, fpr("mod"))
    assert entries() == 0
    revoke(route, repo.path, fpr("pub"))  # the first publisher: another one lists it again
    code, _ = list_run(capsys, repo, run, "pub2")
    assert code == 0 and entries() == 0


@pytest.mark.parametrize("who", ["policy", "c1"])
def test_a_withdrawn_weight_copy_approval_stays_withdrawn(route, who, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    cq._roles(repo, ["c1", "c2", "c3"])
    custody.record(repo, "m", "created", cq.key("runner"), location="s3://a/m", digest=cq.W1,
                   now=cq.AT)  # fmt: skip
    first = cq._approve(repo, "c1")
    cq._approve(repo, "c2")
    quorum.revoke(repo, first, cq.key(who), now=cq.AT + 1)
    revoke(route, repo.path, cq.fpr(who))
    with pytest.raises(quorum.QuorumError, match="1 of 2"):
        cq._copy(repo)


def test_a_stored_loop_stop_still_stops_the_loop(route, tmp_path):
    from opentine.coord import _loop_stop
    from opentine.repository._attest import attest

    repo = Repo.init(tmp_path / "r")
    _pinned(repo, stopper=[fingerprint(APPROVER)])
    other = _loop_stop.stop(repo, "other", key(APPROVER), now=1_800_000_000.0)
    stop = repo.get(other["stop"]).payload()
    claim = {**stop["claim"], "loop": "opt"}
    attest(repo, stop["target_id"], claim, signer=fingerprint(APPROVER), key=key(APPROVER),
           algorithm="ed25519", signed_at=claim.get("at"))  # fmt: skip
    assert _loop_stop.loop_state(repo, "opt")["status"] == "stopped"  # no ref, log or hold row
    revoke(route, repo.path, fingerprint(APPROVER))
    assert _loop_stop.loop_state(repo, "opt")["status"] == "stopped"


def _entry(repo, name: str, revision: int, value: str) -> str:
    return _threshold.add(repo, gov.key(name), threshold="ai-rnd", revision=revision,
                          framework="f", version="1", tier="T", now=gov.T0 + revision,
                          limit={**gov.LIMIT, "value": value})  # fmt: skip


def _state(world) -> str:
    defeater = {"id": "D1", "kind": "threshold", "threshold": "ai-rnd"}
    binds = {"variant": world["variants"][1]}
    return _case_defeaters._threshold(world["repo"], defeater, binds)["state"]


def test_a_crossed_threshold_stays_crossed(route, world):
    repo = world["repo"]
    add_keys(repo.path, policy=gov.fpr("stranger"))  # a second policy key, which stays
    _entry(repo, "stranger", 2, "0.5")
    _threshold.determine(repo, gov.key("policy"), threshold="ai-rnd", lineage="ref", generation=1,
                         variant=world["variants"][1], observed="0.62", evidence=[world["ev"]],
                         now=gov.T0 + 600)  # fmt: skip
    assert _state(world) == "defeated"
    revoke(route, repo.path, gov.fpr("policy"))
    assert _state(world) == "defeated"


def test_an_older_looser_limit_does_not_come_back(route, world):
    repo = world["repo"]
    add_keys(repo.path, policy=gov.fpr("stranger"))
    _entry(repo, "stranger", 2, "0.9")
    _entry(repo, "policy", 3, "0.1")
    revoke(route, repo.path, gov.fpr("policy"))
    found, why = _threshold.current(repo, "ai-rnd")
    assert found is None and "sign a new revision" in why and _state(world) == "defeated"
    _entry(repo, "stranger", 4, "0.1")
    assert _threshold.current(repo, "ai-rnd")[0] is not None


def test_a_tripwire_stays_armed(route, tmp_path, monkeypatch):
    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    add_keys(repo.path, policy=mon.fpr("stranger"))
    registry.write(repo, [wire("w1")], mon.key("stranger"), now=mon.T0 / 1000)
    registry.write(repo, [wire("w1"), wire("w2")], mon.key("policy"), now=mon.T0 / 1000)
    revoke(route, repo.path, mon.fpr("policy"))
    found = registry.current(repo)
    assert found["status"] == "unpinned"  # the head is by a revoked key: sign it again
    assert {w["id"] for w in found["tripwires"]} == {"w1", "w2"}


def test_a_tripped_wire_stays_tripped(route, tmp_path, monkeypatch):
    from opentine import _tripwire_check
    from opentine.monitors.runner import Runner
    from opentine.monitors.suspicion import items

    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    registry.write(repo, [wire("w1")], mon.key("policy"), now=mon.T0 / 1000)
    for n in range(3):
        mon.ingest(repo, [mon.event(f"probe {n}")], mon.T0 + n)
    Runner(repo, mon.config(), "rl", mon.key("monitor"), clock_ms=lambda: mon.T0 + 1_000).once()
    found = items(repo)
    assert found and _tripwire_check.evaluate(repo, now_ms=mon.T0)["tripwires"][0]["tripped"]
    revoke(route, repo.path, mon.fpr("monitor"))
    assert items(repo) == found
    assert _tripwire_check.evaluate(repo, now_ms=mon.T0)["tripwires"][0]["tripped"]


def test_a_tagged_model_organism_stays_gated(route, tmp_path):
    repo = Repo.init(tmp_path / "r")
    runner, policy = key(EVALER), key(APPROVER)
    _pinned(repo, runner=sorted([fingerprint(EVALER), fingerprint(SPARE)]),
            policy=[fingerprint(APPROVER)])  # fmt: skip
    one, two = ("sha256:" + c * 64 for c in "12")
    custody.record(repo, "mo", "created", key(SPARE), location="ckpt/mo.bin", digest=one,
                   tags=[custody.MODEL_ORGANISM])  # fmt: skip
    custody.record(repo, "mo", "approved", policy, location="ckpt/mo.bin", digest=one)
    load = {"command": "load ckpt/mo.bin"}
    assert custody_gate.decide(repo, load)["decision"] == "allow"
    custody.record(repo, "mo", "copied", runner, location="ckpt/mo2.bin", digest=two)
    assert custody_gate.decide(repo, load)["decision"] == "block"  # new bytes, not approved
    revoke(route, repo.path, fingerprint(EVALER))
    assert custody_gate.decide(repo, load)["decision"] == "block"


def test_an_older_budget_policy_does_not_come_back(route, tmp_path, monkeypatch):
    repo = budget.repo.__wrapped__(tmp_path, monkeypatch)
    add_keys(repo.path, policy=budget._fpr("stranger"))
    budget._apply(repo, budget._policy("policy", serial=5, tokens=10))
    revoke(route, repo.path, budget._fpr("policy"))
    budget._apply(repo, budget._policy("stranger", serial=2, tokens=10_000))  # a replay
    found = _budget_status.status(repo, budget.SUBJECT, now_ms=budget.T0)
    assert (found["policy"] or {}).get("serial") != 2


def test_an_older_sampling_policy_does_not_come_back(route, tmp_path, monkeypatch):
    from opentine import _ingest_batch, _ingest_policy

    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)  # its policy keeps every event
    add_keys(repo.path, policy=mon.fpr("stranger"))
    for name, hour, rate in (("stranger", 9, 0.1), ("policy", 10, 1.0)):
        doc = _ingest_policy.build("rl", capture=[], drop=[], rate=rate, seed=mon.SEED,
                                   issued_at=f"2027-01-15T{hour:02d}:00:00Z")  # fmt: skip
        _ingest_policy.record(repo, doc, mon.key(name))
    revoke(route, repo.path, mon.fpr("policy"))
    with pytest.raises(_ingest_batch.IngestError, match="revoked since"):
        _ingest_batch.current_policy(repo, "rl")


@pytest.mark.parametrize("who", [EVALER, APPROVER], ids=["scorer", "approver"])
@pytest.mark.parametrize("named", [True, False], ids=["named", "no-roles"])
def test_promote_refuses_a_revoked_scorer_or_approver(route, who, named, tmp_path, capsys):
    room, repo = Room(tmp_path), Repo.init(tmp_path / "r")
    _pinned(repo, scorer=[fingerprint(EVALER)], approver=[fingerprint(APPROVER)])
    if not named:  # the bundle revokes the key and names no roles at all
        from tests.key_roles_helpers import OWNER, OWNER_NAME
        from tests.revocation_helpers import _trust_bundle

        held = payload(repo.path)
        del held["key_roles"]
        note = _trust_bundle.sign({**held, "serial": held["serial"] + 1}, OWNER, OWNER_NAME)
        (repo.path / "trust-bundle.note").write_bytes(note)
    args = [*_good(room, capsys), "--repo", repo.path.parent.as_posix()]
    revoke(route, repo.path, fingerprint(who))
    code, row = room.promote(capsys, RUN_B, *args)
    assert code == 1
    want = "promote.untrusted-eval" if who == EVALER else "promote.missing-approver"
    assert any(c.startswith(want) for c in _codes(row)), _codes(row)


def test_a_denied_admission_stays_denied(route, tmp_path):
    from opentine import _policy_record
    from opentine.graph import Run, StepKind

    repo = Repo.init(tmp_path / "r")
    _pinned(repo, policy=sorted([fingerprint(SPARE), fingerprint(APPROVER)]))
    steps = Run(id="r", model_info="m", user_prompt="p")
    steps.add_step(StepKind.done, {"text": "ok"})
    run, digest = repo.put_run(steps).run_id, "sha256:" + "d" * 64
    for seed, allowed in ((APPROVER, False), (SPARE, True)):
        rule = {"id": "one", "effect": "require", "outcome": str(allowed).lower(), "code": "c"}
        body = {
            "convention": _policy_record.CONVENTION,
            "verificationResult": "PASSED" if allowed else "FAILED",
            "decision": "allow" if allowed else "deny",
            "policy": {"name": "p", "digest": digest},
            "subject": run,
            "input_digest": digest,
            "rules": [rule],
            "at": "2026-11-29T12:00:00Z",
        }
        _policy_record.record(repo, run, body, key(seed))
    assert not _policy_record.admitted(repo, run, digest, digest)
    revoke(route, repo.path, fingerprint(APPROVER))
    assert not _policy_record.admitted(repo, run, digest, digest)
    assert [(r["claim"]["decision"], r["roles"]) for r in _policy_record.rows(repo, run)
            if r["signer"] == fingerprint(APPROVER)] == [("deny", [])]  # fmt: skip


def test_narrowing_a_promotion_policy_adds_no_signer(route, tmp_path):
    repo = Repo.init(tmp_path / "r")
    _pinned(repo, scorer=[fingerprint(EVALER)])
    revoke(route, repo.path, fingerprint(EVALER))
    policy = {"eval_signers": [fingerprint(EVALER), fingerprint(SPARE)], "approvers": []}
    found = narrowed(policy, repo.path)
    assert found["eval_signers"] == [fingerprint(SPARE)] and found["approvers"] == []
    assert policy["eval_signers"] == [fingerprint(EVALER), fingerprint(SPARE)]


def test_dropping_the_hold_rows_changes_nothing_either(route, tmp_path, monkeypatch):
    repo = mon.repo_fixture.__wrapped__(tmp_path, monkeypatch)
    registry.write(repo, [wire("w1")], mon.key("policy"), now=mon.T0 / 1000)
    edit_holds(holds_path(repo), lambda rows: [])
    revoke(route, repo.path, mon.fpr("policy"))
    assert [w["id"] for w in registry.current(repo)["tripwires"]] == ["w1"]
