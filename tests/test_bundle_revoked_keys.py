"""What a ``revoked_at`` in the owner's trust bundle changes, and what it does not.

Merge gates and the evals and approvals of ``tine promote`` refuse the key. Every other
reader of the pinned roles still follows the roles alone, so a key loses its power, and
what it blocked lifts, when the next bundle no longer names it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _key_roles_pin, _merge_gates, _merge_record, _trust_bundle, cli
from opentine._signing_pins import key_fingerprint
from opentine.promotion.pins import narrowed
from opentine.promotion.tracks import _trust
from opentine.repository import Repo
from tests.key_roles_helpers import (  # noqa: F401
    OWNER,
    OWNER_NAME,
    isolated_trust_config,
    pin_owner,
)
from tests.promote_helpers import APPROVER, EVALER, RUN_B, fingerprint
from tests.test_merge_gate_counts import RUN, TARGET, _approval, _pin, _verdict, _vsa
from tests.test_promote import Room, _codes, _good

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
AT = "2026-06-01T00:00:00Z"
GONE, KEPT = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (71, 72))
OLD, NEW = (key_fingerprint(key.public_key().public_bytes_raw()) for key in (GONE, KEPT))


def _bundle(store: Path, roles: dict[str, list[str]] | None, *revoked: str, serial: int = 1,
            **window: str) -> None:  # fmt: skip
    table = {key: window or {"revoked_at": AT} for key in revoked}
    payload = {"trust_bundle": 1, "serial": serial, "issued_at": AT,
               "trust_policy": {"pin": [NEW], "key_lifecycle": table}}  # fmt: skip
    if roles is not None:
        held = {role: sorted(keys) for role, keys in roles.items()}
        payload["key_roles"] = {"version": 1, "roles": held}
    (store / "trust-bundle.note").write_bytes(_trust_bundle.sign(payload, OWNER, OWNER_NAME))
    pin_owner()


@pytest.fixture
def repo(tmp_path) -> Repo:
    return Repo.init(tmp_path / "r")


def test_the_roles_do_not_change_until_the_bundle_leaves_the_key_out(repo) -> None:
    _bundle(repo.path, {"policy": [OLD, NEW], "monitor": [OLD]}, OLD)
    assert _key_roles_pin.granting(repo.path, "policy")[0] == {OLD, NEW}
    assert _key_roles_pin.granting(repo.path, "monitor")[0] == {OLD}
    assert (_key_roles_pin.pinned(repo.path) or {})["monitor"] == [OLD]
    _bundle(repo.path, {"policy": [NEW]}, OLD, serial=2)
    assert _key_roles_pin.granting(repo.path, "policy")[0] == {NEW}


def test_only_a_revocation_by_the_pinned_owner_counts(repo, monkeypatch) -> None:
    assert _key_roles_pin.revocations(repo.path) == {} == _key_roles_pin.revocations(None)
    _bundle(repo.path, None, OLD, not_after=AT)
    assert _key_roles_pin.revocations(repo.path) == {}
    _bundle(repo.path, None, OLD)
    assert _key_roles_pin.revocations(repo.path) == {OLD: {"revoked_at": AT}}
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.path / "other"))  # no owner is pinned
    assert _key_roles_pin.revocations(repo.path) == {}


def _gate(repo: Repo, rows: dict[str, list[dict]], **rules: object) -> dict:
    policy = {"format": _merge_gates.FORMAT, **rules}
    return _merge_gates.evaluate(policy, rows, RUN, TARGET, repo.path)


def test_a_merge_gate_counts_nothing_a_revoked_key_grants(repo) -> None:
    gone, kept = (key.public_key().public_bytes_raw().hex() for key in (GONE, KEPT))
    evals = {"evals": {"min": 1, "signers": [OLD, NEW]}}
    approvals = {"approvals": {"required": 1, "keys": [gone, kept]}}
    vsa = {"vsa": {"key": _pin(KEPT), "keys": [_pin(GONE)]}}
    cases = [(evals, _verdict(key=GONE), _verdict(key=KEPT)),
             (approvals, _approval(GONE), _approval(KEPT)),
             (vsa, _vsa(GONE), _vsa(KEPT))]  # fmt: skip
    assert all(_gate(repo, {name: [old]}, **rule)["ok"] for rule, old, _ in cases for name in rule)
    _bundle(repo.path, None, OLD)
    for rule, old, new in cases:
        (name,) = rule
        assert not _gate(repo, {name: [old]}, **rule)["ok"]
        assert _gate(repo, {name: [old, new]}, **rule)["ok"]  # a live key gets past it
    veto = _gate(repo, {"approvals": [_approval(GONE, "reject"), _approval(KEPT)]}, **approvals)
    assert veto["failures"] == ["approval: rejected by alice"]
    failed = _gate(repo, {"evals": [_verdict(key=GONE, score=0), _verdict("q2", KEPT)]}, **evals)
    assert failed["failures"] == ["eval: item q1 failed"]


def test_a_merge_gate_fails_while_the_bundle_does_not_open(repo) -> None:
    rule = {"evals": {"min": 1, "signers": [NEW]}}
    _bundle(repo.path, None, OLD)
    assert _gate(repo, {"evals": [_verdict(key=KEPT)]}, **rule)["ok"]
    (repo.path / "trust-bundle.note").unlink()
    (why,) = _gate(repo, {"evals": [_verdict(key=KEPT)]}, **rule)["failures"]
    assert why.startswith("trust bundle missing for the pinned owner")


def test_a_queue_lands_nothing_on_a_revoked_approval(tmp_path) -> None:
    """The landing repository's own bundle reaches the gate."""
    from opentine.coord import _merge_land
    from opentine.graph import Run, StepKind

    repo = Repo.init(tmp_path / "q")
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.done, {"text": "ok"})
    oid = repo.put_run(run).run_id
    record = _merge_record.build_approval(oid, TARGET, "alice", decision="approve")
    signed = _merge_record.sign_approval(record, GONE, algorithm="ed25519")
    key = GONE.public_key().public_bytes_raw().hex()
    gates = {"format": _merge_gates.FORMAT, "approvals": {"required": 1, "keys": [key]}}
    ticket = {"approval": _merge_gates.digest(signed), "spent_fencing": None, "nonce": "n",
              "expires_ms": 1 << 52}  # fmt: skip
    value = {"queue": "q", "entries": [{"run": oid}], "head": None, "fencing": 1,
             "target": TARGET, "gates": gates, "tickets": [ticket]}  # fmt: skip

    def land() -> str:
        found = _merge_land.prepare(repo, value, {"approvals": [signed]}, key=KEPT,
                                    algorithm="ed25519", actor="a", merged_at=AT)  # fmt: skip
        return found["status"]

    assert land() == "landed"
    _bundle(repo.path, None, OLD)
    assert land() == "rejected"


@pytest.mark.parametrize("who", [EVALER, APPROVER], ids=["scorer", "approver"])
@pytest.mark.parametrize("named", [True, False], ids=["named", "no-roles"])
def test_promote_refuses_a_revoked_scorer_or_approver(who, named, tmp_path, capsys) -> None:
    room, repo = Room(tmp_path), Repo.init(tmp_path / "r")
    roles = {"scorer": [fingerprint(EVALER)], "approver": [fingerprint(APPROVER)]}
    args = [*_good(room, capsys), "--repo", repo.path.parent.as_posix()]
    _bundle(repo.path, roles if named else None, fingerprint(who))
    code, row = room.promote(capsys, RUN_B, *args)
    assert code == 1
    want = "promote.untrusted-eval" if who == EVALER else "promote.missing-approver"
    assert any(c.startswith(want) for c in _codes(row)), _codes(row)


def test_narrowing_a_promotion_policy_adds_no_signer(repo) -> None:
    _bundle(repo.path, {"scorer": [OLD]}, OLD)
    policy = {"eval_signers": [OLD, NEW], "approvers": [OLD]}
    found = narrowed(policy, repo.path.parent)
    assert found["eval_signers"] == [NEW] and found["approvers"] == []
    assert found["revoked"][OLD].startswith("lifecycle.revoked")
    assert policy == {"eval_signers": [OLD, NEW], "approvers": [OLD]}


def test_a_drift_track_keeps_the_points_a_revoked_scorer_signed(repo) -> None:
    """They are append-only: no live key could record them again."""
    policy = {"eval_signers": [OLD, NEW], "approvers": []}
    _bundle(repo.path, {"scorer": [OLD, NEW]}, OLD)
    assert _trust(policy, repo.path)["eval_signers"] == sorted([OLD, NEW])
    assert narrowed(policy, repo.path.parent)["track_signers"] == [OLD, NEW]
    named = {"eval_signers": [NEW], "track_signers": [OLD]}  # a safety case cannot widen it
    assert _trust(named, repo.path)["eval_signers"] == [NEW]
    _bundle(repo.path, {"scorer": [NEW]}, OLD, serial=2)
    assert _trust(policy, repo.path)["eval_signers"] == [NEW]


def test_the_promotion_gate_gives_the_tracks_every_listed_signer(monkeypatch, repo) -> None:
    from opentine.promotion import judges, skill, tracks
    from opentine.promotion import monitors as watch

    class Seen(Exception):
        pass

    def findings(policy, *rest):
        raise Seen(policy["eval_signers"])

    for module in (judges, watch):
        monkeypatch.setattr(module, "findings", lambda *given: ([], []))
    monkeypatch.setattr("opentine._regions_pin.promote_findings", lambda *given: ([], []))
    monkeypatch.setattr("opentine._probe_report.findings", lambda *given: ([], []))
    monkeypatch.setattr(skill, "findings", lambda *given, **named: ([], [], None))

    monkeypatch.setattr(tracks, "findings", findings)
    _bundle(repo.path, {"scorer": [OLD, NEW]}, OLD)
    policy = narrowed({"eval_signers": [OLD, NEW], "approvers": []}, repo.path.parent)
    with pytest.raises(Seen) as seen:
        skill.gates(policy, repo.path.parent, RUN_B, None, "prod", None)
    assert seen.value.args == ([OLD, NEW],)


@pytest.mark.parametrize("where", ["bundle", "local"])
def test_recorded_tracks_outlive_a_revoked_scorer(where, tmp_path) -> None:
    from opentine._key_lifecycle import update_registry
    from opentine.promotion import tracks
    from tests.tracks_helpers import TRACKER, pin, tracked

    repo = Repo.init(tmp_path / "t")
    roles = {"scorer": [fingerprint(EVALER), NEW], "policy": [fingerprint(TRACKER)]}
    _bundle(repo.path, roles)
    tracked(repo.path.parent, tmp_path / "e", RUN_B)
    policy = {"alpha": "0.05", "seed": 7, "resamples": 200, "require_tracks": True,
              "track_registry": pin(repo.path.parent), "profile": "rsi",
              "eval_signers": [fingerprint(EVALER), NEW]}  # fmt: skip
    tracks.check_policy(policy)
    assert tracks.findings(policy, repo.path.parent, RUN_B, None) == ([], [])
    if where == "bundle":
        _bundle(repo.path, roles, fingerprint(EVALER), serial=2)
    else:
        update_registry(fingerprint(EVALER), revoked_at=AT)
    assert tracks.findings(policy, repo.path.parent, RUN_B, None) == ([], [])


def test_a_gated_queue_keeps_its_entry_while_the_bundle_does_not_open(tmp_path) -> None:
    from opentine.coord import _merge_queue
    from opentine.coord._tasks import LeaseError
    from opentine.graph import Run, StepKind

    repo = Repo.init(tmp_path / "q")
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.done, {"text": "ok"})
    oid = repo.put_run(run).run_id
    rules = {"evals": {"min": 1, "signers": [NEW]}}
    _merge_queue.init(repo, "q", TARGET, {"format": _merge_gates.FORMAT, **rules})
    _merge_queue.enqueue(repo, "q", oid, "a")
    held = _merge_queue.claim(repo, "q", "w")
    pin_owner()
    with pytest.raises(LeaseError, match="OPENTINE_TRUST_BUNDLE") as refused:
        _merge_queue.land(repo, "q", "w", held["fencing"], evidence={}, key=KEPT)
    assert refused.value.code == "trust-bundle"
    value = _merge_queue.get(repo, "q")
    assert [entry["run"] for entry in value["entries"]] == [oid] and not value["rejected"]
    assert _merge_gates.evaluate({"format": _merge_gates.FORMAT}, {}, oid, TARGET, repo.path)["ok"]


def test_signing_a_bundle_that_names_a_revoked_key_says_so(tmp_path, capsys) -> None:
    owner = tmp_path / "owner.key"
    owner.write_text(OWNER.private_bytes_raw().hex() + "\n", "ascii")
    owner.chmod(0o600)
    policies = Path(_key_roles_pin._config_dir())
    policies.mkdir(parents=True)
    policy = {"pin": [OLD, NEW], "key_lifecycle": {OLD: {"revoked_at": AT}}}
    table = {"version": 1, "policies": {"prod": policy, "clean": {**policy, "pin": [NEW]}}}
    (policies / "trust-policies.json").write_text(json.dumps(table), "utf-8")
    (policies / "trust-policies.json").chmod(0o600)
    roles = tmp_path / "key-roles.toml"
    roles.write_text(f'version = 1\n[roles]\npolicy = ["{OLD}"]\noptimizer = ["{OLD}"]\n', "utf-8")
    argv = ["trust", "bundle", "create", "--key-file", str(owner), "--name", OWNER_NAME,
            "--serial", "1", "--output", str(tmp_path / "b.note"), "--policy"]  # fmt: skip
    cli.main([*argv, "prod", "--key-roles", str(roles)])
    said = " ".join(capsys.readouterr().err.split())
    assert f"the bundle revokes {OLD} and still names it (policy)." in said
    assert "every other check still accepts it. Take the key out" in said
    assert f"the bundle revokes {OLD} and still pins it" in said
    cli.main([*argv, "clean"])
    assert "the bundle revokes" not in capsys.readouterr().err
