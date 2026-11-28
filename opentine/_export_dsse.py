"""Signed in-toto Statements for the standard exports (0.95).

The SLSA provenance, test-result and simple verification result exports
(docs/EXPORTS.md) are in-toto Statement v1 documents in a DSSE envelope signed
with one Ed25519 OpenTine key, the same envelope ``tine export --format intoto``
writes (:mod:`opentine.intoto`). :func:`open_envelope` is the shared reader:
exactly one signature, under the ``did:key`` its ``keyid`` names, over the
pre-authentication encoding, with a statement whose ``predicateType`` the
caller expects. It answers *which* key signed; whether that key is trusted is
the caller's decision (a pinned role or ``--pin``), never the envelope's.

Every refusal is an :class:`ExportError` with a command-level code.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from opentine import _json_shallow
from opentine.intoto import PAYLOAD_TYPE, STATEMENT_TYPE, pae, sign_statement
from opentine.kernel import canonical_json

MAX_BYTES = 1 << 20


class ExportError(ValueError):
    """A refused export or export check; ``code`` is command-level."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fingerprint(private_key: Any) -> str:
    from opentine._signing_pins import key_fingerprint

    return key_fingerprint(private_key.public_key().public_bytes_raw())


def sign(statement: dict[str, Any], private_key: Any) -> dict[str, Any]:
    return sign_statement(statement, private_key)


def envelope_bytes(envelope: dict[str, Any]) -> bytes:
    """One ``.intoto.jsonl`` line: canonical JSON and a newline."""
    return canonical_json(envelope) + b"\n"


def read_envelope(path: str | Path) -> Any:
    """The single envelope in *path* (a JSON object or a one-line JSONL file)."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ExportError("export.malformed", f"envelope exceeds {MAX_BYTES} bytes")
    lines = [line for line in raw.split(b"\n") if line.strip()]
    if len(lines) != 1 and not raw.lstrip().startswith(b"{"):
        raise ExportError("export.malformed", "expected exactly one DSSE envelope")
    text = (lines[0] if len(lines) == 1 else raw).decode("utf-8", "replace")
    try:
        return _json_shallow.loads(text, object_pairs_hook=_json_shallow.unique_pairs)
    except ValueError as exc:
        raise ExportError("export.malformed", f"envelope is not JSON: {exc}") from exc


def _b64(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("not a base64 string")
    return base64.b64decode(value.encode("ascii"), validate=True)


def open_envelope(envelope: Any, predicate_types: tuple[str, ...]) -> tuple[dict, str]:
    """``(statement, signer fingerprint)`` of a well-formed, correctly signed envelope."""
    from opentine._signing_keys import SignatureError
    from opentine._signing_pins import key_fingerprint
    from opentine.did_key import public_from_did

    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        raise ExportError("export.malformed", f"payloadType must be {PAYLOAD_TYPE}")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise ExportError("export.unsigned", "the envelope carries no signature")
    if len(signatures) != 1 or not isinstance(signatures[0], dict):
        raise ExportError("export.malformed", "an export carries exactly one signature")
    entry = signatures[0]
    try:
        body = _b64(envelope.get("payload"))
        key = public_from_did(entry.get("keyid"))
        key.verify(_b64(entry.get("sig")), pae(PAYLOAD_TYPE, body))
    except (InvalidSignature, SignatureError, ValueError, TypeError, binascii.Error) as exc:
        raise ExportError("export.bad-signature", "the signature does not verify") from exc
    try:
        statement = _json_shallow.loads(body.decode("utf-8"),
                                        object_pairs_hook=_json_shallow.unique_pairs)  # fmt: skip
    except (UnicodeDecodeError, ValueError) as exc:
        raise ExportError("export.malformed", "the signed payload is not JSON") from exc
    if not isinstance(statement, dict) or statement.get("_type") != STATEMENT_TYPE:
        raise ExportError("export.malformed", "the payload is not an in-toto Statement v1")
    if statement.get("predicateType") not in predicate_types:
        raise ExportError("export.malformed", f"predicateType is not one of {predicate_types}")
    return statement, key_fingerprint(key.public_bytes_raw())


def same_statement(given: dict[str, Any], recomputed: dict[str, Any]) -> None:
    """Refuse unless the signed statement is byte-for-byte what the inputs give now."""
    if canonical_json(given) != canonical_json(recomputed):
        raise ExportError("export.mismatch", "the signed statement is not what the recorded "
                          "inputs give: a substituted or edited input")  # fmt: skip


__all__ = ["ExportError", "envelope_bytes", "fingerprint", "open_envelope", "read_envelope",
           "same_statement", "sha256_file", "sign"]  # fmt: skip
