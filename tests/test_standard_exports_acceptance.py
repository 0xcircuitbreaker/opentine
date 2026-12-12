"""0.95 acceptance: every standard export end to end, offline, from committed fixtures.

One repository goes through the whole release surface: an upstream grader pin
checked against committed SLSA provenance and policy, a run's SLSA provenance
naming that pin and its eval, the eval's in-toto test-result, an SVR for its
promotion, OMS signing read back by ``tine verify``'s factor, certificate OMS
verify against a committed trusted root. CycloneDX 1.7 citations are covered
by tests/test_aibom.py.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from opentine import _intoto_results as results
from opentine import schemas as _schemas
from opentine.promotion import _decision
from tests._sigstore_fakes import IDENTITY, ISSUER_URL
from tests.exports_helpers import an_eval, key, run_file, statement_of, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401
from tests.promote_helpers import AT, RUN_A

pytestmark = pytest.mark.filterwarnings("ignore::Warning")
DATA = Path(__file__).parent / "data" / "exports"
LATER = "2200-01-01T00:00:00Z"


def _row(capsys, *argv: str) -> tuple[int, dict]:
    code, out, err = tine(capsys, *argv, "--json")
    row = json.loads(out) if out.strip() else {}
    assert row == {} or _schemas.validate_output(row) == [], (argv, row)
    return code, row | ({"_err": err} if code else {})


def test_the_standard_exports_acceptance_path(tmp_path, monkeypatch, capsys):
    world(tmp_path, monkeypatch)
    for name in ("grader.bin", "grader.provenance.json", "upstream-policy.json",
                 "model.cert.oms.json", "trusted_root.json"):  # fmt: skip
        shutil.copyfile(DATA / name, tmp_path / name)
    shutil.copytree(DATA / "model", tmp_path / "model")
    pin = ("exports", "upstream", "--role", "grader", "--subject", "grader.bin", "--provenance",
           "grader.provenance.json", "--policy", "upstream-policy.json", "--repo", "r")  # fmt: skip

    # upstream SLSA at pin time: verified, held; a missing policy fails closed under rsi
    code, row = _row(capsys, *pin, "--key", "scorer.key", "--profile", "rsi")
    assert code == 0 and row["pin"]["status"] == "verified" and row["advisories"] == []
    record = row["record"]
    code, row = _row(capsys, *pin[:-4], "--repo", "r", "--key", "scorer.key", "--profile", "rsi")
    assert code == 1

    # SLSA provenance for the run: pinned runner builder, eval and upstream pin listed
    run_file(tmp_path, parent="base-run")
    an_eval(tmp_path / "ev", "run")
    slsa = ("exports", "slsa", "run.tine", "--repo", "r", "--eval", "ev", "--upstream-pin", record)
    code, _row_out = _row(capsys, *slsa, "--key", "runner.key", "--output", "run.slsa.jsonl")
    assert code == 0
    statement = statement_of((tmp_path / "run.slsa.jsonl").read_text(encoding="utf-8"))
    names = {d["name"] for d in statement["predicate"]["buildDefinition"]["resolvedDependencies"]}
    assert {"eval", "upstream-grader", "parent"} <= names
    code, row = _row(capsys, *slsa, "--verify", "run.slsa.jsonl")
    assert code == 0 and row["verified"] is True
    code, row = _row(capsys, *slsa, "--key", "optimizer.key")
    assert code == 1 and row["reason"] == "slsa.builder-optimizer"

    # in-toto test-result and SVR from the recorded verdicts and promotion
    code, _ = _row(capsys, "exports", "test-result", "ev", "--repo", "r", "--key", "scorer.key",
                   "--output", "tr.jsonl")  # fmt: skip
    tr = statement_of((tmp_path / "tr.jsonl").read_text(encoding="utf-8"))
    assert code == 0 and tr["predicate"]["result"] == "PASSED"
    code, row = _row(capsys, "exports", "test-result", "ev", "--repo", "r", "--verify", "tr.jsonl")
    assert code == 0
    promoted = an_eval(tmp_path / "pev", RUN_A)
    found = results.outcome(promoted)
    digest = hashlib.sha256((promoted / "verdicts.jsonl").read_bytes()).hexdigest()
    claim = {
        "action": "promote",
        "label": "prod",
        "candidate": RUN_A,
        "inputs": [{"uri": f"eval:{found['eval']}", "digest": {"sha256": digest}}],
    }
    decision = _decision(key("scorer"), RUN_A, claim, AT)
    (tmp_path / "decision.json").write_bytes(json.dumps(decision).encode("utf-8"))
    code, out, err = tine(capsys, "exports", "svr", "decision.json", "--eval", "pev", "--key",
                          "scorer.key", "--repo", "r")  # fmt: skip
    assert code == 0, err
    assert "opentine.promoted:labels/prod" in statement_of(out)["predicate"]["properties"]

    # OMS sign, read back unchanged by the SPEC 4.26 factor
    signer = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "m.key").write_bytes(signer.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))  # fmt: skip
    (tmp_path / "m.pub").write_bytes(signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))  # fmt: skip
    code, row = _row(capsys, "export", "oms", "sign", "model", "--key", "m.key", "--out", "k.oms")
    assert code == 0 and row["files"] == 3
    from tests.test_oms_cert import _factor

    assert _factor(tmp_path / "k.oms", tmp_path / "model", tmp_path / "m.pub")["ok"] is True

    # certificate OMS verify from the committed bundle and trusted root, injected clock
    cert = ("export", "oms", "verify", "model.cert.oms.json", "--model", "model",
            "--trusted-root", "trusted_root.json", "--cert-oidc-issuer", ISSUER_URL)  # fmt: skip
    code, row = _row(capsys, *cert, "--cert-identity", IDENTITY, "--now", LATER)
    assert code == 0 and row["code"] == "oms-cert.verified", row
    code, row = _row(capsys, *cert, "--cert-identity", "other@example.com", "--now", LATER)
    assert code != 0 and not row.get("ok")
    (tmp_path / "model" / "extra.bin").write_bytes(b"\x00")
    code, row = _row(capsys, *cert, "--cert-identity", IDENTITY, "--now", LATER)
    assert code != 0 and row["code"] == "oms-cert.extra-file"
