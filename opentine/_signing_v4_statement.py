"""The ``tine-attest/2`` record inside a v4 run's in-toto statement: build and check it."""

from __future__ import annotations

from typing import Any

from opentine._signing_v4 import SCHEME_ATTEST_V2, sign_attestation_v2
from opentine.kernel import parse_oid


def statement_for(run: Any, actual: str, key: Any | None) -> dict[str, Any]:
    """The in-toto statement for a run; a v4 run carries a ``tine-attest/2`` record.

    The subject digest of a v4 run is its root's hex digest (the root names the
    whole run, SPEC 9.1). With an Ed25519 *key* the predicate also carries a
    ``tine-attest/2`` attestation on that root, signed by the envelope's key.
    """
    from opentine.intoto import PREDICATE_TYPE, build_statement

    if not actual.startswith("run:"):
        return build_statement(run, actual)
    statement = build_statement(run, parse_oid(actual)[1])
    if key is not None:
        from opentine._signing_pins import key_fingerprint
        from opentine.intoto import did_from_public, load_ed25519_private

        public = load_ed25519_private(key).public_key()
        payload = {
            "claim": {"predicateType": PREDICATE_TYPE},
            "evidence_ids": [],
            "signer": did_from_public(public),
            # 0.41 (X27): the record names the key that must sign the envelope.
            "signer_key": key_fingerprint(public.public_bytes_raw()),
            "target_id": actual,
        }
        statement["predicate"]["attestation"] = {
            **payload,
            "signature": sign_attestation_v2(payload, key),
        }
    return statement


def check_v4_attestation(
    statement: dict[str, Any], actual: str, envelope_key: str | None = None
) -> str | None:
    """Why a statement's embedded ``tine-attest/2`` record is unacceptable, if it is.

    With *envelope_key* (the DSSE signer's fingerprint) the record must be
    signed by that key, and a record naming a ``signer_key`` must name it.
    """
    record = (statement.get("predicate") or {}).get("attestation")
    if record is None:
        return None
    from opentine.attest_signing import verify_attestation

    if not isinstance(record, dict) or record.get("target_id") != actual:
        return "embedded tine-attest/2 record does not target this run's root"
    block = record.get("signature")
    if not isinstance(block, dict) or block.get("scheme") != SCHEME_ATTEST_V2:
        return "embedded attestation is not tine-attest/2"
    verdict = verify_attestation(record, trust_embedded=True)
    if not verdict.ok:
        return "embedded tine-attest/2 signature does not verify"
    if envelope_key is None:
        return None
    named = record.get("signer_key")
    if named is not None and named != envelope_key:
        return f"tine-attest/2 record names signer {named}, not the envelope's {envelope_key}"
    if verdict.key_fingerprint != envelope_key:
        return "tine-attest/2 record is signed by a different key than the envelope"
    return None


def attestation_binding(statement: dict[str, Any]) -> str | None:
    """``bound`` (names its signer key), ``unbound`` (pre-0.41), or ``None`` (no record)."""
    record = (statement.get("predicate") or {}).get("attestation")
    if not isinstance(record, dict):
        return None
    return "bound" if isinstance(record.get("signer_key"), str) else "unbound"
