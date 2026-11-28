"""Certificate (keyless) OMS verification, offline (``tine export oms verify``, 0.95).

This is an export-side check and never feeds ``tine verify``: SPEC 4.26 keeps
refusing certificate OMS bundles there (``oms.unsupported``). The bundle is a
Sigstore bundle whose DSSE envelope carries the OMS statement and whose
``verificationMaterial`` holds the signing certificate (``certificate`` or
``x509CertificateChain``) and transparency-log entries.

Nothing is fetched. The checks run in order and fail closed:

1. ``receipt``: a log entry verifies under the supplied log key (or the
   trusted root's log valid at its time): SET, inclusion proof to the signed
   tree head, logged body = this envelope and this certificate key. Its
   integrated time must not be later than the injected clock.
2. ``signature``: the DSSE signature verifies under the certificate key.
3. ``chain``: the certificate is code-signing and chains, signature by
   signature, through bundled intermediates to a supplied self-signed root.
4. ``window``: every certificate on the path is valid at the integrated time.
5. ``identity``: the certificate's OIDC issuer equals the pinned issuer and a
   SAN equals the pinned identity (or fully matches the pinned pattern).
6. ``manifest``: resources in strict name order, the subject digest, and the
   model directory exactly (no missing, extra or changed file, no symlink).
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import UTC, datetime
from typing import Any

from opentine import _oms
from opentine._signed_record import RecordError

PREFIX = "oms-cert."


class OmsCertFail(ValueError):
    def __init__(self, check: str, reason: str) -> None:
        super().__init__(reason)
        self.code = PREFIX + check


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _leaf(material: dict) -> list:
    from opentine._keyless_chain import KeylessFail, certificates

    if not any(k in material for k in ("certificate", "x509CertificateChain")):
        raise OmsCertFail("not-certificate", "bundle carries no signing certificate")
    try:
        return certificates(material)
    except KeylessFail as exc:
        raise OmsCertFail("malformed", str(exc)) from None


def _receipt(envelope: dict, entries: list, leaf, log_key, trusted_root):
    from opentine.sigstore_bundle import check_entry

    if not entries:
        raise OmsCertFail("receipt", "bundle carries no transparency-log entry")
    if trusted_root is not None:
        from opentine._keyless_root import root_receipt

        result = root_receipt(trusted_root, envelope, entries, leaf.public_key())
    else:
        results = [check_entry(e, envelope, leaf.public_key(), log_key) for e in entries]
        result = next((r for r in results if r.ok), results[0])
    if not result.ok or result.integrated_time is None:
        raise OmsCertFail("receipt", result.reason)
    return result


def _signature(envelope: dict, payload: bytes, leaf) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise OmsCertFail("signature", "certificate key is not ECDSA")
    message = _oms.pae(_oms.PAYLOAD_TYPE, payload)
    for entry in envelope["signatures"]:
        try:
            sig = base64.b64decode(str(entry.get("sig")), validate=True)
            key.verify(sig, message, ec.ECDSA(hashes.SHA256()))
            return
        except (AttributeError, binascii.Error, InvalidSignature):
            continue
    raise OmsCertFail("signature", "no signature verifies under the certificate key")


def _path(leaf, chain: list, roots: list, trusted_root, when: datetime) -> list:
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID

    from opentine._keyless_chain import KeylessFail, chain_path

    try:
        usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        usage = []
    if ExtendedKeyUsageOID.CODE_SIGNING not in usage:
        raise OmsCertFail("chain", "certificate is not a code-signing certificate")
    try:
        if trusted_root is not None:
            from opentine._keyless_root import root_scts

            roots = trusted_root.fulcio_roots(when)
            root_scts(trusted_root, leaf, roots, required=False)
        return chain_path(leaf, chain, roots)
    except (KeylessFail, ValueError) as exc:
        raise OmsCertFail("chain", str(exc)) from None


def _identity(leaf, policy: dict[str, str]) -> dict[str, Any]:
    from opentine._keyless_identity import facts

    ident = facts(leaf)
    issuer, exact, pattern = policy.get("issuer"), policy.get("identity"), policy.get("pattern")
    if not issuer or bool(exact) == bool(pattern):
        raise OmsCertFail("identity", "the policy must name an issuer and one identity rule")
    if ident.get("issuer") != issuer:
        raise OmsCertFail("identity", f"certificate issuer {ident.get('issuer')!r} is not pinned")
    sans = ident.get("san") or []
    hit = exact in sans if exact else any(re.fullmatch(str(pattern), s) for s in sans)
    if not hit:
        raise OmsCertFail("identity", "no certificate identity matches the pinned identity")
    return {"issuer": ident["issuer"], "san": sans}


def _manifest(payload: bytes, files: dict[str, str]) -> dict[str, Any]:
    from opentine._json_shallow import loads

    try:
        names = [r.get("name") for r in loads(payload)["predicate"]["resources"]]
        model, root, resources, ignored = _oms._statement(payload)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise OmsCertFail("malformed", f"OMS payload is malformed: {exc}") from None
    except RecordError as exc:
        raise OmsCertFail(exc.code.removeprefix("oms."), str(exc)) from None
    if names != [n for n, _ in resources]:
        raise OmsCertFail("unordered", "OMS resources are not in strict name order")
    try:
        _oms.match(root, resources, ignored, files)
    except RecordError as exc:
        raise OmsCertFail(exc.code.removeprefix("oms."), str(exc)) from None
    return {"model": model, "root_digest": "sha256:" + root, "files": len(resources),
            "ignore_paths": sorted(ignored)}  # fmt: skip


def verify(document: Any, files: dict[str, str], *, policy: dict[str, str], now: datetime,
           roots: list | None = None, log_key: Any = None,
           trusted_root: Any = None) -> dict[str, Any]:  # fmt: skip
    """The verified row; raises :class:`OmsCertFail` naming the first failed check."""
    from opentine.sigstore_bundle import split

    if (trusted_root is None) == (roots is None or log_key is None):
        raise OmsCertFail("malformed", "pass a trusted root, or both CA roots and a log key")
    try:
        envelope, material, entries = split(document)
        _, payload = _oms._envelope(document)
    except ValueError as exc:
        raise OmsCertFail("malformed", str(exc)) from None
    except RecordError as exc:
        raise OmsCertFail("malformed", str(exc)) from None
    chain = _leaf(material)
    leaf = chain[0]
    receipt = _receipt(envelope, entries, leaf, log_key, trusted_root)
    when = datetime.fromtimestamp(receipt.integrated_time, tz=UTC)
    if when > now:
        raise OmsCertFail("receipt", "the log's integrated time is later than the clock")
    _signature(envelope, payload, leaf)
    path = _path(leaf, chain[1:], roots or [], trusted_root, when)
    if any(not c.not_valid_before_utc <= when <= c.not_valid_after_utc for c in path):
        raise OmsCertFail("window", "a certificate is not valid at the log's integrated time")
    identity = _identity(leaf, policy)
    return {**_manifest(payload, files), "identity": identity, "integrated_time": _stamp(when),
            "log_index": receipt.log_index, "verified_at": _stamp(now)}  # fmt: skip


__all__ = ["PREFIX", "OmsCertFail", "verify"]
