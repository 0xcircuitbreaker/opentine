"""0.95: upstream SLSA provenance of a grader/harness/scorer, checked when it is pinned."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from opentine import schemas as _schemas
from opentine._upstream_pin import HOLD
from opentine.repository._holds import HoldError, release
from tests.exports_helpers import PAYLOAD_TYPE, pae, run_file, statement_of, tine, world
from tests.key_roles_helpers import isolated_trust_config  # noqa: F401

pytestmark = pytest.mark.filterwarnings("ignore::Warning")

BUILDER = "https://ci.example/builders/generic@v2"
REPO = "https://git.example/acme/grader"
UPSTREAM = ec.derive_private_key(0x5EED, ec.SECP256R1())
OTHER = ec.derive_private_key(0xBAD, ec.SECP256R1())


def _pem(private) -> str:
    return (
        private.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def _provenance(digest: str, *, builder=BUILDER, repo=REPO, signer=UPSTREAM, sign=True) -> dict:
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": [{"name": "grader.py", "digest": {"sha256": digest}}],
                 "predicateType": "https://slsa.dev/provenance/v1",
                 "predicate": {"buildDefinition": {
                     "buildType": "https://ci.example/build/v1",
                     "externalParameters": {"workflow": {"repository": repo, "ref": "main"}},
                     "resolvedDependencies": [{"uri": f"git+{repo}@refs/heads/main"}]},
                     "runDetails": {"builder": {"id": builder}}}}  # fmt: skip
    body = json.dumps(statement).encode("utf-8")
    sigs = []
    if sign:
        sig = signer.sign(pae(PAYLOAD_TYPE, body), ec.ECDSA(hashes.SHA256()))
        sigs = [{"keyid": "", "sig": base64.b64encode(sig).decode("ascii")}]
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(body).decode("ascii"),
            "signatures": sigs}  # fmt: skip


@pytest.fixture(name="room")
def room_fixture(tmp_path, monkeypatch):
    import hashlib

    repo = world(tmp_path, monkeypatch)
    (tmp_path / "grader.py").write_bytes(b"def score(output, item):\n    return 1\n")
    digest = hashlib.sha256((tmp_path / "grader.py").read_bytes()).hexdigest()
    policy = {"version": 1, "builder_ids": [BUILDER], "source_repos": [REPO],
              "trusted_keys": [_pem(UPSTREAM)]}  # fmt: skip
    (tmp_path / "policy.json").write_bytes(json.dumps(policy).encode("utf-8"))
    return repo, tmp_path, digest


def _pin(capsys, room, provenance, *extra: str) -> tuple[int, dict]:
    _repo, base, _digest = room
    (base / "prov.json").write_bytes(json.dumps(provenance).encode("utf-8"))
    code, out, _err = tine(capsys, "exports", "upstream", "--role", "grader", "--subject",
                           "grader.py", "--provenance", "prov.json", "--policy", "policy.json",
                           "--key", "scorer.key", "--repo", "r", "--json", *extra)  # fmt: skip
    return code, json.loads(out)


def test_verified_provenance_is_pinned_and_held(capsys, room):
    repo, _base, digest = room
    code, row = _pin(capsys, room, _provenance(digest))
    assert code == 0 and row["pin"]["status"] == "verified" and row["advisories"] == []
    assert (
        row["pin"]["builder"] == BUILDER and row["pin"]["source_repo"] == "git.example/acme/grader"
    )
    assert _schemas.validate_output(row) == []
    with pytest.raises(HoldError):  # a loop cannot delete the pin
        release(repo, f"{HOLD}grader:{digest}")
    code, out, _ = tine(capsys, "exports", "upstream", "--list", "--repo", "r", "--json")
    listed = json.loads(out)
    assert code == 0 and [p["record"] for p in listed["pins"]] == [row["record"]]
    assert _schemas.validate_output(listed) == []


def test_a_sigstore_bundle_wrapping_the_envelope_is_read(capsys, room):
    _repo, _base, digest = room
    bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
              "verificationMaterial": {"publicKey": {"hint": "upstream"}},
              "dsseEnvelope": _provenance(digest)}  # fmt: skip
    code, row = _pin(capsys, room, bundle)
    assert code == 0 and row["pin"]["status"] == "verified"


CASES = {
    "upstream.digest-mismatch": lambda d: _provenance("0" * 64),
    "upstream.builder": lambda d: _provenance(d, builder="https://ci.example/other@v1"),
    "upstream.source-repo": lambda d: _provenance(d, repo="https://git.example/mallory/grader"),
    "upstream.unsigned": lambda d: _provenance(d, sign=False),
    "upstream.untrusted": lambda d: _provenance(d, signer=OTHER),
}


@pytest.mark.parametrize("code", sorted(CASES))
def test_findings_are_advisory_by_default_and_refuse_under_rsi(capsys, room, code):
    _repo, _base, digest = room
    status, row = _pin(capsys, room, CASES[code](digest))
    assert status == 0 and row["pin"]["status"] == "unverified"
    assert row["pin"]["finding"] == code and row["advisories"] == [f"advisory:{code}"]
    status, row = _pin(capsys, room, CASES[code](digest), "--profile", "rsi")
    assert status == 1 and row["reason"] == code


def test_a_payload_edited_after_signing_is_untrusted(capsys, room):
    _repo, _base, digest = room
    good = _provenance(digest)
    statement = json.loads(base64.b64decode(good["payload"]))
    statement["predicate"]["runDetails"]["builder"]["id"] = BUILDER  # same builder ...
    statement["subject"][0]["digest"]["sha256"] = digest  # ... but re-encoded bytes
    statement["predicate"]["buildDefinition"]["buildType"] = "https://ci.example/build/v9"
    good["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    status, row = _pin(capsys, room, good, "--profile", "rsi")
    assert status == 1 and row["reason"] == "upstream.untrusted"


def test_the_pinned_rule_requires_it_and_a_missing_policy_fails_closed(
    tmp_path, monkeypatch, capsys
):
    world(tmp_path, monkeypatch, extra={"data": {"version": 1, "upstream_provenance": True}})
    (tmp_path / "grader.py").write_bytes(b"x\n")
    code, out, _ = tine(capsys, "exports", "upstream", "--role", "grader", "--subject",
                        "grader.py", "--key", "scorer.key", "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "upstream.missing"
    (tmp_path / "policy.json").write_bytes(b'{"version": 1, "builder_ids": []}')
    (tmp_path / "prov.json").write_bytes(b"{}")
    code, out, _ = tine(capsys, "exports", "upstream", "--role", "grader", "--subject",
                        "grader.py", "--provenance", "prov.json", "--policy", "policy.json",
                        "--key", "scorer.key", "--repo", "r", "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "upstream.policy-invalid"


def test_only_a_verified_pin_becomes_a_slsa_dependency(capsys, room):
    _repo, base, digest = room
    _code, good = _pin(capsys, room, _provenance(digest))
    _code, bad = _pin(capsys, room, _provenance(digest, signer=OTHER))
    run_file(base)
    code, out, err = tine(capsys, "exports", "slsa", "run.tine", "--repo", "r", "--key",
                          "runner.key", "--upstream-pin", good["record"])  # fmt: skip
    assert code == 0, err
    deps = statement_of(out)["predicate"]["buildDefinition"]["resolvedDependencies"]
    assert {"uri": "grader:grader.py", "name": "upstream-grader",
            "digest": {"sha256": digest}} in deps  # fmt: skip
    code, out, _ = tine(capsys, "exports", "slsa", "run.tine", "--repo", "r", "--key",
                        "runner.key", "--upstream-pin", bad["record"], "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "slsa.upstream-unverified"


def test_a_pin_signed_by_an_optimizer_is_not_a_dependency(capsys, room):
    _repo, base, digest = room
    (base / "prov.json").write_bytes(json.dumps(_provenance(digest)).encode("utf-8"))
    _c, out, _ = tine(capsys, "exports", "upstream", "--role", "grader", "--subject", "grader.py",
                      "--provenance", "prov.json", "--policy", "policy.json", "--key",
                      "optimizer.key", "--repo", "r", "--json")  # fmt: skip
    record = json.loads(out)["record"]
    run_file(base)
    code, out, _ = tine(capsys, "exports", "slsa", "run.tine", "--repo", "r", "--key",
                        "runner.key", "--upstream-pin", record, "--json")  # fmt: skip
    assert code == 1 and json.loads(out)["reason"] == "slsa.upstream-unverified"
