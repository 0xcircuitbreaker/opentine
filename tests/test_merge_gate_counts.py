"""What a merge gate counts: one verdict per judged item, and only keys still in force."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _eval_verdict, _merge_gates, _merge_record
from opentine._key_lifecycle import registry_path, update_registry
from opentine._signing_pins import key_fingerprint
from opentine.intoto import sign_statement
from opentine.remote._vsa import build_vsa

TARGET = "heads/main"


def _key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


@pytest.fixture(autouse=True)
def config(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))


def _raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


RUN = "run:" + _sha("run")
SCORER = _key(1)


def _verdict(item: str = "q1", key: Any = SCORER, **given: Any) -> dict:
    fields = {"eval": _sha("e"), "dataset": _sha("d"), "item": item, "item_digest": _sha(item),
              "run": RUN, "scorer": "exact", "scorer_version": "1", "score": 1, "threshold": 1,
              "created_at": "2026-12-01T00:00:00Z", **given}  # fmt: skip
    return _eval_verdict.make(key, **fields)


def _gate(evidence: dict, **rules: Any) -> dict:
    return _merge_gates.evaluate({"format": _merge_gates.FORMAT, **rules}, evidence, RUN, TARGET)


def _evals(rows: list[dict], least: int = 3, signers: list[Any] | None = None) -> dict:
    listed = [key_fingerprint(_raw(key)) for key in signers or [SCORER]]
    return _gate({"evals": rows}, evals={"min": least, "signers": listed})


@pytest.mark.parametrize(
    "rows",
    [
        [_verdict()] * 3,
        [_verdict(created_at=f"2026-12-0{day}T00:00:00Z") for day in (1, 2, 3)],
        [_verdict(scorer_version=version) for version in "123"],
        [_verdict(name, item_digest=_sha("q1")) for name in "abc"],
    ],
    ids=["copies", "signed again", "scorer version", "renamed item"],
)
def test_one_judged_item_counts_once(rows: list[dict]) -> None:
    found = _evals(rows)
    assert found["failures"] == ["eval: 1 passing verdicts, 3 required (2 repeated)"]
    assert found["gates"] == [] and _evals(rows, 1)["ok"]


def test_a_second_signer_does_not_count_an_item_again() -> None:
    rows = [_verdict(), _verdict(key=_key(2))]
    assert not _evals(rows, 2, [SCORER, _key(2)])["ok"]


def test_different_items_evals_datasets_and_scorers_each_count() -> None:
    rows = [_verdict(), _verdict("q2"), _verdict(eval=_sha("e2")), _verdict(dataset=_sha("d2")),
            _verdict(scorer="regex")]  # fmt: skip
    found = _evals([*rows, rows[0]], 5)
    assert found["ok"] and len(found["gates"]) == 5
    assert found["gates"][0]["digest"] == _merge_gates.digest(rows[0])


def test_a_failed_verdict_still_blocks() -> None:
    rows = [_verdict(), _verdict(score=0)]
    assert _evals(rows, 1)["failures"] == ["eval: item q1 failed"]


def _limit(key: Ed25519PrivateKey, **window: str) -> None:
    update_registry(key_fingerprint(_raw(key)), **window)


def _approval(key: Ed25519PrivateKey, decision: str = "approve", at: str | None = None) -> dict:
    record = _merge_record.build_approval(RUN, TARGET, "alice", decision=decision)
    return _merge_record.sign_approval(record, key, algorithm="ed25519", signed_at=at)


def _approvals(rows: list[dict], *keys: Ed25519PrivateKey, required: int = 1) -> dict:
    rule = {"required": required, "keys": [_raw(key).hex() for key in keys]}
    return _gate({"approvals": rows}, approvals=rule)


def test_a_revoked_eval_signer_adds_nothing_and_can_still_block() -> None:
    other = _key(2)
    rows = [_verdict(), _verdict("q2", key=other)]
    assert _evals(rows, 2, [SCORER, other])["ok"]
    _limit(SCORER, revoked_at="2026-06-01T00:00:00Z")
    found = _evals(rows, 2, [SCORER, other])
    assert found["failures"] == ["eval: 1 passing verdicts, 2 required (1 by a withdrawn key)"]
    assert not _gate({"evals": rows}, evals={"min": 2})["ok"]  # nor with no signer list
    # It cannot use up the item either: another signer's verdict on it counts.
    assert _evals([_verdict(), _verdict(key=other)], 1, [SCORER, other])["ok"]
    failed = _evals([_verdict("q2", key=other), _verdict(score=0)], 1, [SCORER, other])
    assert failed["failures"] == ["eval: item q1 failed"]


def test_a_revoked_approver_cannot_approve_and_can_still_reject() -> None:
    alice, bob = _key(3), _key(4)
    rows = [_approval(alice), _approval(bob)]
    assert _approvals(rows, alice, bob, required=2)["ok"]
    _limit(alice, revoked_at="2026-06-01T00:00:00Z")
    found = _approvals(rows, alice, bob, required=2)
    assert found["failures"] == ["approval: 1 approvals, 2 required (1 by a withdrawn key)"]
    assert _approvals(rows, alice, bob)["ok"]
    vetoed = _approvals([_approval(alice, "reject"), _approval(bob)], alice, bob)
    assert vetoed["failures"] == ["approval: rejected by alice"]


def test_a_rotated_key_counts_for_what_it_signed_inside_its_window() -> None:
    alice = _key(3)
    _limit(alice, not_after="2026-06-01T00:00:00Z")
    assert _approvals([_approval(alice, at="2026-05-01T00:00:00Z")], alice)["ok"]
    assert not _approvals([_approval(alice, at="2026-07-01T00:00:00Z")], alice)["ok"]


def _pin(key: Ed25519PrivateKey) -> str:
    return base64.urlsafe_b64encode(_raw(key)).decode("ascii")


def _vsa(key: Ed25519PrivateKey) -> dict:
    at = "2026-12-01T00:00:00Z"
    return sign_statement(build_vsa("t", TARGET, RUN, ["OK"], time_verified=at), key)


def test_a_withdrawn_server_key_admits_nothing() -> None:
    old, new = _key(5), _key(6)
    rule = {"key": _pin(new), "keys": [_pin(old)]}
    made = _vsa(old)
    assert _gate({"vsa": [made]}, vsa=rule)["ok"]
    _limit(old, not_after="2026-06-01T00:00:00Z")  # it states a later time
    assert not _gate({"vsa": [made]}, vsa=rule)["ok"]
    _limit(old, not_after="2026-12-31T00:00:00Z")
    assert _gate({"vsa": [made]}, vsa=rule)["ok"]
    _limit(old, revoked_at="2026-06-01T00:00:00Z")
    found = _gate({"vsa": [made]}, vsa=rule)
    assert found["failures"] == [f"vsa: no valid VSA for {RUN} (withdrawn-key)"]
    assert _gate({"vsa": [made, _vsa(new)]}, vsa=rule)["ok"]


def test_an_unreadable_key_registry_admits_nothing() -> None:
    registry_path().parent.mkdir(parents=True)
    registry_path().write_bytes(b"{")
    assert not _evals([_verdict()], 1)["ok"]
    assert not _approvals([_approval(SCORER)], SCORER)["ok"]


@pytest.mark.parametrize("at", ["9999-12-31T12:00:00-23:59", "0001-01-01T00:00:00+23:59",
                                "9999-12-31T12:00-23:59"])  # fmt: skip
def test_a_signing_time_outside_the_calendar_is_read_as_no_time(at: str) -> None:
    limited, free = _key(3), _key(4)
    _limit(limited, revoked_at="2026-06-01T00:00:00Z")
    rows = [_approval(limited, at=at), _approval(free)]
    assert _approvals(rows, limited, free)["ok"]
    assert not _approvals(rows[:1], limited, free)["ok"]


@pytest.mark.parametrize("value", ["9999-12-31T12:00:00-23:59", "0001-01-01T00:00:00+23:59",
                                   "2026-06-01T24:00:00Z", "2026-02-30T00:00:00Z"])  # fmt: skip
def test_every_time_reader_refuses_a_time_outside_the_calendar(value: str) -> None:
    from opentine import _key_lifecycle
    from opentine._pyz import _delegation, _keyless

    with pytest.raises(ValueError):
        _key_lifecycle.parse_time(value, "signed_at")
    with pytest.raises(ValueError):
        _delegation.parse_time(value, "signed_at")
    with pytest.raises(ValueError):
        _keyless._time(value, "signed_at")
