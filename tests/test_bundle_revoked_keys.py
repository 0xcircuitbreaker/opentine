"""A key that the owner's trust bundle both names and revokes holds no role.

The bundle's ``key_lifecycle`` counts wherever ``tine key revoke`` does, and wherever a
pinned role grants something. What restricts stays: an optimizer key is still one, a role
held only by a revoked key is not an unnamed role, and a revoked approver can still reject.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import (
    _aibom,
    _budget_status,
    _canary,
    _containment_records,
    _custody_quorum,
    _dataset_version,
    _experiment_check,
    _ingest_policy,
    _key_roles_pin,
    _organism,
    _regions_pin,
    _rl_audit,
    _sabotage,
    _trust_bundle,
    cli,
)
from opentine._containment_records import fingerprint
from opentine._dataset_withdraw_auth import authority
from opentine._history_merge_repo import _signer_may_merge
from opentine._holdout import HoldoutError, require_role
from opentine._holdout_access import _eval_keys
from opentine._inspect_roles import classify
from opentine._key_roles import KeyRoleError, check_separation
from opentine._lineage_trust import load_trust
from opentine._oversight_gate import tally
from opentine._slsa_provenance import runner
from opentine._transcript_flags import labeller_state
from opentine._weight_custody_gate import _may_tag
from opentine.coord._loop_stop import _stopper
from opentine.promotion import pins
from opentine.repository import Repo
from tests.key_roles_helpers import (  # noqa: F401
    OWNER,
    OWNER_NAME,
    isolated_trust_config,
    pin_owner,
)

pytestmark = pytest.mark.filterwarnings("ignore::UserWarning")
AT = "2026-06-01T00:00:00Z"
GONE, KEPT = (Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (71, 72))
OLD, NEW = fingerprint(GONE), fingerprint(KEPT)


def _pin(store: Path, roles: dict[str, list[str]], revoked: bool, **window: str) -> None:
    limits = {"revoked_at": AT} if revoked else window
    policy = {"pin": [NEW], "key_lifecycle": {OLD: limits}}
    held = {"version": 1, "roles": {role: sorted(keys) for role, keys in roles.items()}}
    payload = {"trust_bundle": 1, "serial": 1, "issued_at": AT, "trust_policy": policy,
               "key_roles": held}  # fmt: skip
    (store / "trust-bundle.note").write_bytes(_trust_bundle.sign(payload, OWNER, OWNER_NAME))
    pin_owner()


@pytest.fixture
def repo(tmp_path) -> Repo:
    return Repo.init(tmp_path / "r")


def test_a_revoked_key_is_granted_no_role(repo) -> None:
    _pin(repo.path, {"policy": [OLD, NEW], "monitor": [OLD]}, revoked=False)
    assert _key_roles_pin.granting(repo.path, "policy")[0] == {OLD, NEW}
    _pin(repo.path, {"policy": [OLD, NEW], "monitor": [OLD]}, revoked=True)
    assert _key_roles_pin.granting(repo.path, "policy")[0] == {NEW}
    keys, why = _key_roles_pin.granting(repo.path, "monitor")
    assert keys == set() and "every pinned monitor key is withdrawn: lifecycle.revoked" in why


def test_a_key_past_its_last_day_keeps_its_role(repo) -> None:
    """A role check knows no signing time, so only a revocation takes the role away."""
    _pin(repo.path, {"policy": [OLD]}, revoked=False, not_after=AT)
    assert _key_roles_pin.granting(repo.path, "policy")[0] == {OLD}


@pytest.mark.parametrize("revoked", [False, True])
def test_the_other_role_checks_agree(repo, revoked) -> None:
    roles = ("runner", "scorer", "verdict", "eval", "optimizer")
    _pin(repo.path, {r: [OLD] for r in roles if r != "optimizer"}, revoked)
    want = not revoked
    assert (_containment_records.role_state(repo, OLD, "runner") == "verified") is want
    assert labeller_state(repo, OLD)[0] is want
    assert (OLD in _experiment_check.roles(repo.path)["roles"]["verdict"]) is want
    assert (OLD in (_key_roles_pin.pinned(repo.path) or {})["verdict"]) is want
    if want:
        runner(repo.path, OLD)
        require_role(repo.path.parent, OLD, "eval")
        return
    with pytest.raises(ValueError, match="not a pinned runner key"):
        runner(repo.path, OLD)
    with pytest.raises(HoldoutError):
        require_role(repo.path.parent, OLD, "eval")


#: One grant per module that reads the roles itself: ``(role, whether OLD has it)``.
GRANTS = {
    "aibom": ("curator", lambda repo: OLD in _aibom.curators(repo.path.parent)),
    "regions": ("policy", lambda repo: OLD in _regions_pin._allowed(repo.path.parent)[0]),
    "sabotage": ("scorer", lambda repo: OLD in _sabotage.scorers(repo)[0]),
    "dataset": ("curator", lambda repo: _dataset_version._roles(repo, OLD, ("curator",))[0]),
    "ingest": ("policy", lambda repo: not _ingest_policy.judge(OLD, _resolve(repo))),
    "writer": ("runner", lambda repo: not _ingest_policy.judge_writer(OLD, _resolve(repo))),
    "audit": ("auditor", lambda repo: not _rl_audit.judge_auditor(OLD, _resolve(repo))),
    "inspect": ("scorer", lambda repo: classify(repo.path.parent, OLD)["status"] == "pinned"),
    "merge": ("policy", lambda repo: _signer_may_merge(repo, GONE) is None),
    "custody": ("custodian", lambda repo: OLD in _custody_quorum.policy(repo)["custodians"]),
    "organism": ("runner", lambda repo: _organism.verification(
        repo, {"signed": True, "signer": OLD}, ("runner",)) == "verified"),
    "stop": ("stopper", lambda repo: _stopper(repo, OLD) == "verified"),
}  # fmt: skip


def _resolve(repo) -> dict:
    return _key_roles_pin.resolve(repo.path)


@pytest.mark.parametrize("name", sorted(GRANTS))
def test_each_reader_of_the_roles_leaves_a_revoked_key_out(repo, name) -> None:
    role, holds = GRANTS[name]
    _pin(repo.path, {role: [OLD]}, revoked=False)
    assert holds(repo)
    _pin(repo.path, {role: [OLD]}, revoked=True)
    try:
        assert not holds(repo)
    except ValueError as exc:  # a reader that refuses
        assert "policy" in str(exc)


def test_what_restricts_still_sees_the_roles_as_signed(repo) -> None:
    roles = {"custodian": [OLD], "stopper": [OLD], "scorer": [OLD], "dataset": [OLD],
             "eval": [OLD], "runner": [OLD], "curator": [OLD]}  # fmt: skip
    _pin(repo.path, roles, revoked=True)
    assert _custody_quorum.policy(repo)["required"]  # a quorum nobody can reach, not none
    assert _stopper(repo, NEW) == "unverified: the signer is not a stopper key"
    with pytest.raises(KeyRoleError):  # it may not become a candidate's signing key
        check_separation(repo.path, OLD)
    assert _canary._counting_keys(repo.path.parent) == {OLD}  # its canaries still count
    assert _canary._counting_keys(repo.path.parent, "scorer") == set()
    assert _eval_keys(repo.path.parent) == {OLD}  # its accesses still use up the budget
    assert _may_tag(repo, OLD)  # its tag on dangerous weights stays
    run = "run:sha256:" + "0" * 64
    assert authority(repo, run, OLD, "privacy")[0] is None
    assert authority(repo, run, OLD, "privacy", signed=True)[0] == "curator-takedown"
    row = {"id": "x", "signed": True, "signer": NEW}
    assert _budget_status._signer_findings(row, _resolve(repo))[0]["code"].endswith("signer")


def test_an_optimizer_key_stays_one_after_a_revocation(repo) -> None:
    _pin(repo.path, {"optimizer": [OLD], "scorer": [OLD]}, revoked=True)
    assert _key_roles_pin.pinned(repo.path) == {
        **dict.fromkeys(_key_roles_pin.resolve(repo.path)["roles"], []),
        "optimizer": [OLD],
    }


def test_a_role_held_only_by_a_revoked_key_is_still_a_named_role(repo) -> None:
    """Dropping the last key must not read as: nobody asked for a signature."""
    _pin(repo.path, {"policy": [OLD], "scorer": [OLD]}, revoked=True)
    policy = {"sha256": "a" * 64, "label_policy_sha256": "b" * 64}
    signed = repo.path.parent / "policy.json"
    for key in (GONE, KEPT):
        signed.write_text(json.dumps(pins.sign_policy(key, policy, AT)), "utf-8")
        row, refused = pins.policy_pin(repo.path.parent, policy, "sha256:" + "0" * 64, [signed])
        assert row is None and [r["code"] for r in refused] == ["promote.policy-unsigned"]
    trust = load_trust(repo.path.parent)
    assert trust is not None and trust["eval_signers"] == trust["decision_signers"] == []


@pytest.mark.parametrize("revoked", [{}, {OLD: "lifecycle.revoked: why"}])
def test_a_revoked_approver_does_not_approve_and_can_reject(revoked) -> None:
    policy = {"humans": {}, "tiers": {"high": {"k": 1, "approvers": [OLD]}}}
    state = {"status": "pinned", "policy": policy, "role_status": "pinned", "revoked": revoked,
             "roles": {"approver": [OLD]}}  # fmt: skip
    row = {"id": "x", "signer": OLD, "signed": True, "bind": None, "human": None, "decided_at": AT}
    found = tally(state, ["high"], [{**row, "decision": "approve"}])
    assert found["state"] == ("pending" if revoked else "approved")
    assert [r["why"] for r in found["uncounted"]] == (["key-withdrawn"] if revoked else [])
    assert tally(state, ["high"], [{**row, "decision": "reject"}])["state"] == "rejected"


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
    assert f"the bundle revokes {OLD} and still names it (pin, policy)" in capsys.readouterr().err
    cli.main([*argv, "clean"])
    assert "still names it" not in capsys.readouterr().err


def test_a_scorer_role_without_a_live_key_leaves_no_eval_signer(repo) -> None:
    from opentine.promotion.tracks import _trust

    policy = {"eval_signers": [OLD, NEW]}
    assert _trust(policy, repo.path)["eval_signers"] == sorted([OLD, NEW])
    _pin(repo.path, {"scorer": [OLD]}, revoked=False)
    assert _trust(policy, repo.path)["eval_signers"] == [OLD]
    _pin(repo.path, {"scorer": [OLD], "optimizer": [OLD]}, revoked=True)
    assert _trust(policy, repo.path) == {"eval_signers": [], "optimizer": [OLD]}
    _pin(repo.path, {"scorer": [OLD, NEW]}, revoked=True)
    assert _trust(policy, repo.path)["eval_signers"] == [NEW]
    _pin(repo.path, {"optimizer": [NEW]}, revoked=True)
    assert _trust(policy, repo.path)["eval_signers"] == [NEW]
