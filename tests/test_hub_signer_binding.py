"""T1: a hub record's ``signer`` field must name the key that actually signed it.

Without the binding, a record signed by any Ed25519 key could claim a trusted
publisher's fingerprint and be read as that publisher's listing.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _hub_records
from opentine.repository._attest import attest
from tests.hub_helpers import AT, KEYS, a_run, fpr, node
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401


def _claim(item: str) -> dict:
    return {
        "convention": _hub_records.LISTING,
        "kind": "run",
        "item": item,
        "digest": item.split(":", 1)[1],
        "title": "t",
        "tags": [],
        "visibility": "public",
    }


def test_a_record_signed_by_one_key_cannot_claim_a_trusted_signer(tmp_path):
    repo = node(tmp_path, "a")
    _hub_records.check_signer(repo, fpr("pub"), _hub_records.PUBLISHER)  # B is trusted
    claim = _claim(a_run(repo))
    attacker = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEYS["anyone"]))
    forged = attest(
        repo, a_run(repo, "x"), claim, signer=fpr("pub"), key=attacker,
        algorithm="ed25519", signed_at=AT,
    )  # fmt: skip
    payload = repo.get(forged).payload()
    assert payload["signer"] == fpr("pub") != fpr("anyone")
    assert _hub_records.opened(payload) == (
        None,
        "the signer field does not name the key that signed",
    )
    # The honest record from the same key opens, naming that key.
    honest = attest(
        repo, a_run(repo, "y"), claim, signer=fpr("anyone"), key=attacker,
        algorithm="ed25519", signed_at=AT,
    )  # fmt: skip
    assert _hub_records.opened(repo.get(honest).payload()) == (claim, fpr("anyone"))
