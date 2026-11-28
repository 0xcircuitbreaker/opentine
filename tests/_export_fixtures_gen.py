"""Regenerate the committed standard-export fixtures in ``tests/data/exports``.

Run ``python -m tests._export_fixtures_gen`` from the repository root. The
fixtures are offline trust material: a certificate (keyless) OMS bundle over
``model/`` with the trusted root of the throwaway CA and log that issued it,
and an upstream SLSA provenance envelope for ``grader.bin`` with the owner
policy that trusts its signer. Tests read them as committed bytes.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests._oms_fixtures import cert_bundle, payload_for
from tests._sigstore_fakes import FakeFulcio, FakeLog
from tests.exports_helpers import PAYLOAD_TYPE, pae
from tests.test_trusted_root_0_18 import make_root

HERE = Path(__file__).parent / "data" / "exports"
BUILDER = "https://ci.example/builders/generic@v2"
REPO = "https://git.example/acme/grader"


def _write(path: Path, doc: dict) -> None:
    path.write_bytes((json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def _model(root: Path) -> Path:
    model = root / "model"
    (model / "tok").mkdir(parents=True, exist_ok=True)
    (model / "config.bin").write_bytes(b"\x00config\x01")
    (model / "tok" / "vocab.bin").write_bytes(b"\x02a\x03b")
    (model / "weights.bin").write_bytes(bytes(range(256)))
    return model


def _upstream(root: Path) -> None:
    signer = ec.generate_private_key(ec.SECP256R1())
    grader = root / "grader.bin"
    grader.write_bytes(b"\x00grader\x01")
    digest = hashlib.sha256(grader.read_bytes()).hexdigest()
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": [{"name": "grader.bin", "digest": {"sha256": digest}}],
                 "predicateType": "https://slsa.dev/provenance/v1",
                 "predicate": {"buildDefinition": {
                     "buildType": "https://ci.example/build/v1",
                     "externalParameters": {"workflow": {"repository": REPO, "ref": "main"}},
                     "resolvedDependencies": [{"uri": f"git+{REPO}@refs/heads/main"}]},
                     "runDetails": {"builder": {"id": BUILDER}}}}  # fmt: skip
    body = json.dumps(statement, sort_keys=True).encode("utf-8")
    sig = signer.sign(pae(PAYLOAD_TYPE, body), ec.ECDSA(hashes.SHA256()))
    _write(
        root / "grader.provenance.json",
        {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(body).decode("ascii"),
            "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode("ascii")}],
        },
    )
    pem = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    _write(root / "upstream-policy.json",
           {"version": 1, "builder_ids": [BUILDER], "source_repos": [REPO],
            "trusted_keys": [pem.decode("ascii")]})  # fmt: skip


def main() -> None:
    HERE.mkdir(parents=True, exist_ok=True)
    model = _model(HERE)
    fulcio, log = FakeFulcio(), FakeLog()
    _write(HERE / "model.cert.oms.json", cert_bundle(payload_for(model), fulcio, log))
    _write(HERE / "trusted_root.json", make_root(log, fulcio, ct=None))
    _upstream(HERE)


if __name__ == "__main__":
    main()
