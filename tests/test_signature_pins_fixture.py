"""One verdict per stored block, in every verifier.

``tests/data/signature_blocks.json`` holds one format v4 run signed in several
ways and, per case, the keys a caller passes and the verdict every verifier must
give, down to the fingerprint of the key it rests on. The reference, the TS
verifier (``ts/verifier/test/signatureblocks.test.ts``) and the pyz answer it.
It lives outside the frozen conformance families: ``pins`` is not an op argument.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from opentine._pyz import _conform_sig, _sig
from opentine._signing_pins import key_fingerprint
from opentine._signing_v4 import sign_artifact_v4, verify_artifact_v4
from tests.conformance.cases_sig_v4 import AT, V4_DOC
from tests.conformance.keys import HMAC_A

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "data" / "signature_blocks.json"
FIELDS = ("ok", "state", "algorithm", "key_id", "signer", "signed_at", "reason")
ONE, TWO = bytes([31]) * 32, bytes([32]) * 32


def _block(seed: bytes, name: str, **extra: Any) -> dict[str, Any]:
    block = sign_artifact_v4(V4_DOC, seed, algorithm="ed25519", key_id=name, signer=name,
                             signed_at=AT)  # fmt: skip
    return {**block, **extra}


def _verdict(document: dict, keys: dict) -> Any:
    return verify_artifact_v4(
        document,
        hmac_key=bytes.fromhex(keys["hmac_key"]) if "hmac_key" in keys else None,
        public_key=bytes.fromhex(keys["public_key"]) if "public_key" in keys else None,
        trust_embedded=bool(keys.get("trust_embedded")),
        pins=frozenset(keys.get("pins", ())),
    )


def _answer(document: dict, keys: dict) -> dict[str, Any]:
    found = _verdict(document, keys)
    row = {name: getattr(found, name) for name in FIELDS}
    return {**row, "key_fingerprint": found.key_fingerprint}


def build() -> dict[str, Any]:
    one, two = _block(ONE, "one"), _block(TWO, "two")
    shared = sign_artifact_v4(V4_DOC, HMAC_A, signed_at=AT)
    pub = {"one": one["public_key"], "two": two["public_key"]}
    pin = {name: key_fingerprint(bytes.fromhex(key)) for name, key in pub.items()}
    lists = {
        "one": [one],
        "both": [one, two],
        "named-then-two": [_block(ONE, "one", value="00" * 64), two],
        "relabelled-then-two": [{**two, "public_key": pub["one"]}, two],
        "hmac-then-two": [shared, two],
    }
    tofu = {"trust_embedded": True}
    asks = {
        "embedded": tofu,
        "pin-one": {**tofu, "pins": [pin["one"]]},
        "pin-two": {**tofu, "pins": [pin["two"]]},
        "pin-either": {**tofu, "pins": [pin["one"], pin["two"]]},
        "key-one": {"public_key": pub["one"]},
        "key-two": {"public_key": pub["two"]},
        "key-two-pin-one": {"public_key": pub["two"], "pins": [pin["one"]]},
        "hmac": {"hmac_key": HMAC_A.hex()},
        "hmac-pin-two": {"hmac_key": HMAC_A.hex(), "pins": [pin["two"]]},
        "none": {},
    }
    cases = [{"id": f"{name}.{ask}", "signatures": name, "keys": keys,
              "expect": _answer({**V4_DOC, "signatures": blocks}, keys)}
             for name, blocks in lists.items() for ask, keys in asks.items()]  # fmt: skip
    return {"about": "verdicts over runs with several signature blocks (py, ts and pyz); "
                     "regenerate with python -m tests.test_signature_pins_fixture",
            "document": V4_DOC, "pins": pin, "signatures": lists, "cases": cases}  # fmt: skip


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE.read_bytes().decode("utf-8"))


CASES = _fixture()["cases"] if FIXTURE.is_file() else []


def _document(case: dict) -> dict:
    held = _fixture()
    return {**held["document"], "signatures": held["signatures"][case["signatures"]]}


def test_the_fixture_is_current_and_covers_both_answers() -> None:
    assert _fixture() == json.loads(json.dumps(build()))
    states = {c["expect"]["state"] for c in CASES}
    assert states == {"verified", "verified-tofu", "mismatch", "no-key"}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_a_verdict_names_a_key_the_caller_accepts(case: dict) -> None:
    """The property itself, not the recorded answer: a pass is by an accepted key's block."""
    found = _verdict(_document(case), case["keys"])
    if not found.ok:
        return
    alone = _verdict({**_document(case), "signatures": [found.block]}, case["keys"])
    assert alone.ok and alone.key_fingerprint == found.key_fingerprint
    if pins := case["keys"].get("pins"):
        assert found.key_fingerprint in pins


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_the_pyz_agrees(case: dict) -> None:
    if "pins" in case["keys"]:  # the pyz takes a key, never a fingerprint
        return
    given, document = case["keys"], _document(case)
    keys = {n: bytes.fromhex(given[n]) if n in given else None for n in ("hmac_key", "public_key")}
    held = {**keys, "trust_embedded": bool(given.get("trust_embedded"))}
    want = case["expect"]
    assert _conform_sig.verify_v4(document, held) == {name: want[name] for name in FIELDS}
    if not held["trust_embedded"]:  # its command line has no trust-on-first-use
        ok, state, _reason = _sig.artifact_verdict(document, True, **keys)
        assert (ok, state) == (want["ok"], want["state"])


if __name__ == "__main__":
    FIXTURE.write_bytes((json.dumps(build(), indent=1, sort_keys=True) + "\n").encode())
    sys.stdout.write(f"{FIXTURE}\n")
