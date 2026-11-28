"""Produce an OMS model signature (``tine export oms sign``, 0.95).

The output is the bundle :mod:`opentine._oms` verifies: a Sigstore bundle v0.3
whose DSSE envelope carries an in-toto Statement v1 with predicate type
``https://model_signing/signature/v1.0``, ``files`` serialization, one
``{name, algorithm, digest}`` resource per file in name order, and a subject
whose ``sha256`` is SHA-256 over the raw resource digests in that order. It is
signed with ECDSA P-256 over the DSSE pre-authentication encoding, so ``tine
verify --model-signature`` checks it with the public key alone.

The manifest is deterministic: the same files and ignore list give the same
payload bytes. A symlink anywhere under the model is refused, and every path
left out is named in ``ignore_paths``; nothing is skipped silently. The bundle
is verified against the signing key and the directory before it is returned,
and the key it reports is the one that signed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from opentine import _oms
from opentine._signed_record import RecordError

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def _no(code: str, message: str) -> RecordError:
    return RecordError("oms." + code, message)


def clean_ignore(paths: list[str]) -> list[str]:
    """Normalised, sorted, de-duplicated relative POSIX ignore paths; refuse escapes."""
    out = set()
    for raw in paths:
        text = raw.replace("\\", "/").strip("/")
        parts = text.split("/")
        if not text or raw.startswith(("/", "\\")) or any(p in ("", ".", "..") for p in parts):
            raise _no("malformed", f"ignore path must be relative and inside the model: {raw!r}")
        out.add(PurePosixPath(*parts).as_posix())
    return sorted(out)


def private_key(raw: bytes, label: str = "the key") -> Any:
    """The ECDSA P-256 private key in a PEM; asks for a passphrase only when encrypted."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from opentine._key_store import PEM_ENCRYPTED, passphrase

    secret = passphrase(label) if raw.lstrip().startswith(PEM_ENCRYPTED) else None
    try:
        key = serialization.load_pem_private_key(raw, password=secret)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"cannot read {label}: wrong passphrase or not a PEM key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError(f"{label} is not an ECDSA P-256 private key")
    return key


def point(private: Any) -> bytes:
    """The 65-byte uncompressed public point, as :mod:`opentine._oms` pins keys."""
    from cryptography.hazmat.primitives import serialization

    return private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def fingerprint(private: Any) -> str:
    return "sha256:" + hashlib.sha256(point(private)).hexdigest()


def statement(name: str, files: dict[str, str], ignore: list[str]) -> dict[str, Any]:
    """The OMS statement over ``{posix name: sha256 hex}`` minus the ignored paths."""
    kept = sorted((n, d) for n, d in files.items() if not _oms._ignored(n, ignore))
    if not kept:
        raise _no("malformed", "the model holds no file to sign")
    root = hashlib.sha256(b"".join(bytes.fromhex(d) for _, d in kept)).hexdigest()
    return {
        "_type": _oms.STATEMENT,
        "subject": [{"name": name, "digest": {"sha256": root}}],
        "predicateType": _oms.PREDICATE,
        "predicate": {
            "serialization": {"method": "files", "hash_type": "sha256", "ignore_paths": ignore},
            "resources": [{"name": n, "algorithm": "sha256", "digest": d} for n, d in kept],
        },
    }


def payload_bytes(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign_dir(model: str | Path, private: Any, *, ignore: list[str], name: str | None = None,
             skip: tuple[Path, ...] = ()) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
    """``(bundle, summary)`` for the model at *model*; ``RecordError`` on refusal."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    base = Path(model)
    if base.is_symlink():
        raise _no("unsupported", "the model path is a symlink")
    if not base.exists():
        raise _no("missing-file", f"no model at {base.as_posix()}")
    files = _oms.digest_dir(base, skip=skip)
    doc = statement(name or base.resolve().name, files, ignore)
    payload = payload_bytes(doc)
    sig = private.sign(_oms.pae(_oms.PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    key = fingerprint(private)
    envelope = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadType": _oms.PAYLOAD_TYPE,
        "signatures": [{"sig": base64.b64encode(sig).decode("ascii"), "keyid": key}],
    }
    bundle = {"mediaType": BUNDLE_MEDIA_TYPE,
              "verificationMaterial": {"publicKey": {"hint": key}},
              "dsseEnvelope": envelope}  # fmt: skip
    checked = _oms.check(bundle, files, point(private))  # the signer is the signing key
    if checked["key"] != key:
        raise _no("bad-signature", "the bundle does not verify under the signing key")
    summary = {"model": doc["subject"][0]["name"], "root_digest": checked["root_digest"],
               "files": checked["files"], "ignore_paths": ignore, "used_key_fingerprint": key,
               "payload_sha256": hashlib.sha256(payload).hexdigest()}  # fmt: skip
    return bundle, summary


__all__ = ["BUNDLE_MEDIA_TYPE", "clean_ignore", "fingerprint", "point", "private_key",
           "sign_dir", "statement"]  # fmt: skip
