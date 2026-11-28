"""Certificate (keyless) OMS bundles from the throwaway CA and log of the keyless tests.

:class:`tests._sigstore_fakes.FakeFulcio` issues the leaf for an ephemeral P-256
key and :class:`tests._sigstore_fakes.FakeLog` logs the DSSE entry and returns
a real receipt (SET, inclusion proof, signed tree head). No network.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from opentine import _oms, _oms_sign
from opentine.rekor import entry_from_response
from tests._sigstore_fakes import FakeFulcio, FakeLog


def payload_for(model: Path, *, reorder: bool = False) -> bytes:
    doc = _oms_sign.statement(model.name, _oms.digest_dir(model), [])
    if reorder:
        doc["predicate"]["resources"].reverse()
    return _oms_sign.payload_bytes(doc)


def cert_bundle(payload: bytes, fulcio: FakeFulcio, log: FakeLog) -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = fulcio.issue(key.public_key())
    sig = key.sign(_oms.pae(_oms.PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    envelope = {"payload": base64.b64encode(payload).decode(), "payloadType": _oms.PAYLOAD_TYPE,
                "signatures": [{"sig": base64.b64encode(sig).decode(), "keyid": ""}]}  # fmt: skip
    pem = leaf.public_bytes(serialization.Encoding.PEM)
    proposed = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {"proposedContent": {
        "envelope": json.dumps(envelope, sort_keys=True, separators=(",", ":")),
        "verifiers": [base64.b64encode(pem).decode()]}}}  # fmt: skip
    entry = entry_from_response(log.accept(proposed))
    certs = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
             for c in (leaf, fulcio.inter)]  # fmt: skip
    return {"mediaType": _oms_sign.BUNDLE_MEDIA_TYPE,
            "verificationMaterial": {
                "x509CertificateChain": {"certificates": [{"rawBytes": c} for c in certs]},
                "tlogEntries": [entry]},
            "dsseEnvelope": envelope}  # fmt: skip


def write_json(path: Path, doc: dict) -> Path:
    path.write_bytes((json.dumps(doc, sort_keys=True) + "\n").encode("utf-8"))
    return path
