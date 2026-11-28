"""Check an upstream SLSA provenance against an owner policy, offline (0.95).

A grader, harness or scorer that someone else builds can ship SLSA
provenance: an in-toto Statement in a DSSE envelope, bare or inside a
Sigstore bundle's ``dsseEnvelope``. :func:`check` accepts it only when

* a signature verifies under a key the policy trusts (Ed25519 as 64 hex or
  PEM, ECDSA P-256/P-384 as PEM); none at all is ``upstream.unsigned``, none
  under a trusted key is ``upstream.untrusted``;
* a subject's sha256 is the pinned file's (``upstream.digest-mismatch``);
* the builder id is one the policy names (``upstream.builder``);
* the source repository is one the policy names (``upstream.source-repo``).

The policy (``opentine.upstream-policy/1``, JSON)::

    {"version": 1, "builder_ids": ["..."], "source_repos": ["..."],
     "trusted_keys": ["<PEM or 64 hex>"]}

A policy missing any field refuses (``upstream.policy-invalid``): it fails
closed. A bundle whose only verification material is a certificate names no
key this check can trust offline and is ``upstream.untrusted``. Codes are
command-level, never ``tine verify`` codes.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from opentine import _json_shallow
from opentine._export_dsse import ExportError
from opentine.intoto import PAYLOAD_TYPE, pae

PREDICATES = ("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2")
STATEMENTS = ("https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1")
FIELDS = ("builder_ids", "source_repos", "trusted_keys")
_HEX = re.compile(r"[0-9a-f]{64}")


def load_policy(raw: bytes) -> dict[str, Any]:
    try:
        doc = _json_shallow.loads(raw.decode("utf-8"), object_pairs_hook=_json_shallow.unique_pairs)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ExportError("upstream.policy-invalid", f"policy is not JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != 1 or set(doc) - {"version", *FIELDS}:
        raise ExportError("upstream.policy-invalid", "policy needs version 1 and only "
                          f"{', '.join(FIELDS)}")  # fmt: skip
    for name in FIELDS:
        values = doc.get(name)
        if (
            not isinstance(values, list)
            or not values
            or not all(isinstance(v, str) and v for v in values)
        ):
            raise ExportError("upstream.policy-invalid", f"policy {name} is a non-empty list")
    return doc


def _key(text: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    if _HEX.fullmatch(text.strip()):
        return ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(text.strip()))
    key = load_pem_public_key(text.encode("utf-8"))
    if not isinstance(key, ed25519.Ed25519PublicKey | ec.EllipticCurvePublicKey):
        raise ExportError("upstream.policy-invalid", "trusted keys are Ed25519 or ECDSA")
    return key


def _verifies(key: Any, sig: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            digest = hashes.SHA384() if key.curve.key_size == 384 else hashes.SHA256()
            key.verify(sig, message, ec.ECDSA(digest))
        else:
            key.verify(sig, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def envelope_of(raw: bytes) -> dict[str, Any]:
    """The DSSE envelope in *raw*: bare, or a Sigstore bundle's ``dsseEnvelope``."""
    try:
        doc = _json_shallow.loads(raw.decode("utf-8").strip(),
                                  object_pairs_hook=_json_shallow.unique_pairs)  # fmt: skip
    except (UnicodeDecodeError, ValueError) as exc:
        raise ExportError("upstream.malformed", f"provenance is not JSON: {exc}") from exc
    if isinstance(doc, dict) and isinstance(doc.get("dsseEnvelope"), dict):
        return doc["dsseEnvelope"]
    if not isinstance(doc, dict) or "payload" not in doc:
        raise ExportError("upstream.malformed", "no DSSE envelope in the provenance")
    return doc


def _signed_body(envelope: dict[str, Any], keys: list[Any]) -> bytes:
    kind = envelope.get("payloadType")
    if kind != PAYLOAD_TYPE:
        raise ExportError("upstream.malformed", f"payloadType must be {PAYLOAD_TYPE}")
    try:
        body = base64.b64decode(str(envelope.get("payload")), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ExportError("upstream.malformed", "payload is not base64") from exc
    sigs = envelope.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise ExportError("upstream.unsigned", "the provenance carries no signature")
    message = pae(str(kind), body)
    for entry in sigs:
        try:
            sig = base64.b64decode(str((entry or {}).get("sig")), validate=True)
        except (binascii.Error, ValueError, AttributeError):
            continue
        if any(_verifies(key, sig, message) for key in keys):
            return body
    raise ExportError("upstream.untrusted", "no signature verifies under a trusted key")


def _repo(text: str) -> str:
    text = text.strip().lower().removeprefix("git+")
    text = re.split(r"[@#?]", text.split("://", 1)[-1], maxsplit=1)[0]
    return text.removesuffix("/").removesuffix(".git")


def _facts(predicate: dict[str, Any], kind: str) -> tuple[str | None, list[str]]:
    if kind.endswith("v0.2"):
        builder = (predicate.get("builder") or {}).get("id")
        source = ((predicate.get("invocation") or {}).get("configSource") or {}).get("uri")
        return builder, [source] if isinstance(source, str) else []
    definition = predicate.get("buildDefinition") or {}
    builder = ((predicate.get("runDetails") or {}).get("builder") or {}).get("id")
    external = definition.get("externalParameters") or {}
    workflow = external.get("workflow") if isinstance(external.get("workflow"), dict) else {}
    sources = [workflow.get("repository"), external.get("source"), external.get("repository")]
    sources = [s for s in sources if isinstance(s, str) and s]
    deps = definition.get("resolvedDependencies") or []
    if not sources and isinstance(deps, list) and deps and isinstance(deps[0], dict):
        # no declared source: only the first dependency is the source, never any other
        sources = [s for s in [deps[0].get("uri")] if isinstance(s, str) and s]
    return builder, sources


def check(raw: bytes, policy: dict[str, Any], subject_sha256: str) -> dict[str, Any]:
    """``{"builder", "source_repo", "predicate_type"}`` of provenance that passes."""
    try:
        keys = [_key(text) for text in policy["trusted_keys"]]
    except (ValueError, TypeError) as exc:
        raise ExportError("upstream.policy-invalid", f"a trusted key does not load: {exc}") from exc
    body = _signed_body(envelope_of(raw), keys)
    try:
        statement = _json_shallow.loads(body.decode("utf-8"),
                                        object_pairs_hook=_json_shallow.unique_pairs)  # fmt: skip
        kind = statement["predicateType"]
        if statement.get("_type") not in STATEMENTS or kind not in PREDICATES:
            raise ValueError("not an in-toto SLSA provenance statement")
        subjects = statement["subject"]
        predicate = statement["predicate"]
        if not isinstance(subjects, list) or not isinstance(predicate, dict):
            raise ValueError("subject or predicate has the wrong shape")
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
        raise ExportError("upstream.malformed", f"signed payload refused: {exc}") from exc
    digests = {(s.get("digest") or {}).get("sha256") for s in subjects if isinstance(s, dict)}
    if subject_sha256 not in digests:
        raise ExportError("upstream.digest-mismatch", "no subject is the pinned file")
    builder, sources = _facts(predicate, kind)
    if builder not in policy["builder_ids"]:
        raise ExportError("upstream.builder", f"builder {builder!r} is not one the policy names")
    allowed = {_repo(r) for r in policy["source_repos"]}
    source = next((s for s in sources if _repo(s) in allowed), None)
    if source is None:
        raise ExportError("upstream.source-repo", "no source repository the policy names")
    return {"builder": builder, "source_repo": _repo(source), "predicate_type": kind}


__all__ = ["FIELDS", "PREDICATES", "check", "envelope_of", "load_policy"]
