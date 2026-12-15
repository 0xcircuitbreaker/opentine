"""T7 and T12: ``apply_pins`` directly, and signature metadata must be strings."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine._signing_pins import apply_pins, key_fingerprint
from opentine._signing_verify import SignatureError, SignatureResult, sign_block

PINNED = key_fingerprint(b"\x01" * 32)
OTHER = key_fingerprint(b"\x02" * 32)


def _result(ok: bool = True, state: str = "verified-embedded") -> SignatureResult:
    return SignatureResult(ok, state, "ed25519", None, None, None, "ok")


def test_no_pins_leaves_the_result_as_it_was():
    result = _result()
    assert apply_pins(result, OTHER, frozenset()) is result


def test_a_failed_result_is_never_upgraded_by_a_pin():
    failed = _result(ok=False, state="mismatch")
    assert apply_pins(failed, PINNED, frozenset({PINNED})) is failed


def test_a_pinned_key_verifies():
    pinned = apply_pins(_result(), PINNED, frozenset({PINNED}))
    assert (pinned.ok, pinned.state, pinned.reason) == (True, "verified", "ok (pinned key)")


@pytest.mark.parametrize(("fingerprint", "named"), [(OTHER, OTHER), (None, "no Ed25519 key")])
def test_an_unpinned_or_absent_key_fails(fingerprint, named):
    refused = apply_pins(_result(), fingerprint, frozenset({PINNED}))
    assert (refused.ok, refused.state) == (False, "mismatch")
    assert refused.reason == f"{named} is not a pinned key"


@pytest.mark.parametrize("metadata", [{"key_id": 1}, {"signer": b"x"}, {"signed_at": 0}])
@pytest.mark.parametrize("algorithm", ["ed25519", "hmac-sha256"])
def test_non_string_signature_metadata_is_refused(metadata, algorithm):
    key = Ed25519PrivateKey.generate() if algorithm == "ed25519" else b"k" * 32
    with pytest.raises(SignatureError, match="^signature metadata values must be strings$"):
        sign_block(
            lambda header: b"message", key, algorithm=algorithm, scheme="tine-sig/1", **metadata
        )
    # The same call with string metadata signs.
    assert sign_block(lambda header: b"message", key, algorithm=algorithm, scheme="tine-sig/1")
