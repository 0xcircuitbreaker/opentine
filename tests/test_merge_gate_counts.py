"""What a merge gate counts: one verdict per judged item."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _eval_verdict, _merge_gates
from opentine._signing_pins import key_fingerprint

TARGET = "heads/main"


def _key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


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
