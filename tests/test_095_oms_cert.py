"""0.95: the certificate ``tine export oms verify``, offline, with an injected clock.

Signing writes an OMS bundle that the existing key path of ``tine verify
--model-signature`` accepts. Certificate (keyless) bundles are verified only by
the export-side command, offline, under supplied roots and a pinned identity,
with an injected clock; ``tine verify`` still refuses them (SPEC 4.26). The CA
and log are the throwaway fakes of the keyless tests. No network.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from opentine import _oms, _oms_factor, _oms_sign, cli
from opentine._signed_record import RecordError
from tests._oms_fixtures import cert_bundle, payload_for, write_json
from tests._sigstore_fakes import IDENTITY, ISSUER_URL, FakeFulcio, FakeLog
from tests.test_trusted_root_0_18 import make_root

LATER = "2200-01-01T00:00:00Z"


def _tine(*argv: str) -> int:
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        return int(exc.code or 0)
    return 0


def _json(capsys, *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    code = _tine(*argv, "--json")
    out = capsys.readouterr().out
    return code, json.loads(out) if out.strip() else {}


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    model = tmp_path / "tiny"
    (model / "tok").mkdir(parents=True)
    (model / "config.json").write_bytes(b"{}\n")
    (model / "tok" / "vocab.txt").write_bytes(b"a\nb\n")
    (model / "weights.bin").write_bytes(bytes(range(256)))
    private = ec.generate_private_key(ec.SECP256R1())
    key = tmp_path / "model.key"
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))  # fmt: skip
    pub = tmp_path / "model.pub"
    pub.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))  # fmt: skip
    return tmp_path, model, key, pub


def _factor(bundle: Path, model: Path, pub: Path) -> dict:
    """The ``tine verify --model-signature`` factor (SPEC 4.26)."""
    ns = argparse.Namespace(model_signature=bundle.as_posix(), model_path=model.as_posix(),
                            model_pubkey=pub.as_posix())  # fmt: skip
    return _oms_factor.model_signature(ns)


# --- certificate verify --------------------------------------------------------- #


@pytest.fixture
def keyless(ws):
    tmp_path, model, _key, _pub = ws
    fulcio, log = FakeFulcio(), FakeLog()
    roots = tmp_path / "roots.pem"
    roots.write_bytes(fulcio.roots_pem())
    log_pem = tmp_path / "log.pem"
    log_pem.write_bytes(log.public_pem())
    bundle = write_json(tmp_path / "cert.oms.json", cert_bundle(payload_for(model), fulcio, log))
    return tmp_path, model, fulcio, log, bundle, roots, log_pem


def _cert_verify(capsys, keyless, *extra: str, bundle: Path | None = None,
                 identity: tuple[str, ...] = ("--cert-identity", IDENTITY),
                 issuer: str = ISSUER_URL, now: str = LATER) -> tuple[int, dict]:  # fmt: skip
    _tmp, model, _f, _l, default, roots, log_pem = keyless
    keys = extra or ("--fulcio-root", roots.as_posix(), "--rekor-key", log_pem.as_posix())
    return _json(capsys, "export", "oms", "verify", (bundle or default).as_posix(), "--model",
                 model.as_posix(), *keys, "--cert-oidc-issuer", issuer, *identity,
                 "--now", now)  # fmt: skip


def test_a_certificate_bundle_verifies_offline_under_pinned_identity(keyless, capsys) -> None:
    code, row = _cert_verify(capsys, keyless)
    assert code == 0 and row["ok"] and row["code"] == "oms-cert.verified", row
    assert row["identity"] == {"issuer": ISSUER_URL, "san": [IDENTITY]} and row["files"] == 3
    pattern = ("--cert-identity-regexp", r"[a-z-]+@example\.com")
    assert _cert_verify(capsys, keyless, identity=pattern)[0] == 0


def test_a_trusted_root_json_is_accepted_in_place_of_key_files(keyless, capsys) -> None:
    tmp_path, _model, fulcio, log, *_ = keyless
    root = write_json(tmp_path / "trusted_root.json", make_root(log, fulcio, ct=None))
    code, row = _cert_verify(capsys, keyless, "--trusted-root", root.as_posix())
    assert code == 0 and row["ok"], row
    both = ("--trusted-root", root.as_posix(), "--rekor-key", keyless[6].as_posix())
    assert _cert_verify(capsys, keyless, *both)[0] == 2


def test_tine_verify_still_refuses_certificate_bundles(keyless) -> None:
    tmp_path, model, *_rest, bundle, _roots, _log = keyless
    pub = tmp_path / "model.pub"
    factor = _factor(bundle, model, pub)
    assert factor["ok"] is False and factor["reason"] == "oms.unsupported"
    with pytest.raises(RecordError) as caught:
        _oms.check(json.loads(bundle.read_bytes()), None, None)
    assert caught.value.code == "oms.unsupported"


@pytest.mark.parametrize(("identity", "issuer"), [
    (("--cert-identity", IDENTITY), "https://other-issuer.example"),
    (("--cert-identity", "someone-else@example.com"), ISSUER_URL),
    (("--cert-identity-regexp", "signer"), ISSUER_URL),  # a pattern must match a whole SAN
])  # fmt: skip
def test_a_wrong_issuer_or_identity_fails(keyless, capsys, identity, issuer) -> None:
    code, row = _cert_verify(capsys, keyless, identity=identity, issuer=issuer)
    assert code == 1 and row["code"] == "oms-cert.identity", row


def test_a_certificate_expired_at_the_integrated_time_fails(ws, capsys) -> None:
    tmp_path, model, *_ = ws
    fulcio, log = FakeFulcio(), FakeLog()
    log.time_offset = 24 * 3600  # logged a day after the ten-minute leaf expired
    bundle = write_json(tmp_path / "late.json", cert_bundle(payload_for(model), fulcio, log))
    (tmp_path / "r.pem").write_bytes(fulcio.roots_pem())
    (tmp_path / "l.pem").write_bytes(log.public_pem())
    keyless = (tmp_path, model, fulcio, log, bundle, tmp_path / "r.pem", tmp_path / "l.pem")
    code, row = _cert_verify(capsys, keyless)
    assert code == 1 and row["code"] == "oms-cert.window", row


def test_the_injected_clock_refuses_a_log_time_from_its_future(keyless, capsys) -> None:
    code, row = _cert_verify(capsys, keyless, now="2000-01-01T00:00:00Z")
    assert code == 1 and row["code"] == "oms-cert.receipt"
    assert _cert_verify(capsys, keyless, now="not-a-time")[0] == 2


def _tampered(bundle: Path, change) -> Path:
    doc = json.loads(bundle.read_bytes())
    change(doc["verificationMaterial"]["tlogEntries"][0])
    return write_json(bundle.with_name("tampered.json"), doc)


def _swap_hashes(e: dict) -> None:
    e["inclusionProof"]["hashes"] = list(reversed(e["inclusionProof"]["hashes"]))


def _bad_set(e: dict) -> None:
    e["inclusionPromise"]["signedEntryTimestamp"] = base64.b64encode(b"x" * 70).decode()


def _later(e: dict) -> None:
    e["integratedTime"] = str(int(e["integratedTime"]) + 1)


def _other_body(e: dict) -> None:
    e["canonicalizedBody"] = base64.b64encode(b"{}").decode()


@pytest.mark.parametrize("change", [_swap_hashes, _bad_set, _later, _other_body])
def test_a_tampered_log_entry_fails(keyless, capsys, change) -> None:
    code, row = _cert_verify(capsys, keyless, bundle=_tampered(keyless[4], change))
    assert code == 1 and row["code"] == "oms-cert.receipt", row


def test_another_log_key_or_ca_root_fails(keyless, capsys) -> None:
    tmp_path = keyless[0]
    other_log = tmp_path / "other-log.pem"
    other_log.write_bytes(FakeLog().public_pem())
    other_ca = tmp_path / "other-ca.pem"
    other_ca.write_bytes(FakeFulcio().roots_pem())
    code, row = _cert_verify(capsys, keyless, "--fulcio-root", keyless[5].as_posix(),
                             "--rekor-key", other_log.as_posix())  # fmt: skip
    assert code == 1 and row["code"] == "oms-cert.receipt"
    code, row = _cert_verify(capsys, keyless, "--fulcio-root", other_ca.as_posix(),
                             "--rekor-key", keyless[6].as_posix())  # fmt: skip
    assert code == 1 and row["code"] == "oms-cert.chain"


def test_a_key_signed_bundle_is_not_a_certificate_bundle(ws, capsys) -> None:
    tmp_path, model, key, _pub = ws
    assert _tine("oms", "sign", model.as_posix(), "--key", key.as_posix()) == 0
    fulcio, log = FakeFulcio(), FakeLog()
    keys = tmp_path / "r.pem", tmp_path / "l.pem"
    keys[0].write_bytes(fulcio.roots_pem())
    keys[1].write_bytes(log.public_pem())
    keyless = (tmp_path, model, fulcio, log, tmp_path / "tiny.oms.json", *keys)
    code, row = _cert_verify(capsys, keyless)
    assert code == 1 and row["code"] == "oms-cert.not-certificate"


def _edit(model: Path, kind: str) -> None:
    if kind == "missing":
        (model / "tok" / "vocab.txt").unlink()
    elif kind == "extra":
        (model / "extra.bin").write_bytes(b"x")
    elif kind == "changed":
        (model / "config.json").write_bytes(b"{ }\n")
    elif kind == "symlink":
        os.symlink(model / "config.json", model / "link.json")


@pytest.mark.parametrize(("kind", "code"), [
    ("missing", "oms-cert.missing-file"), ("extra", "oms-cert.extra-file"),
    ("changed", "oms-cert.digest-mismatch"), ("symlink", "oms-cert.unsupported"),
])  # fmt: skip
def test_the_directory_must_match_the_manifest_exactly(keyless, capsys, kind, code) -> None:
    try:
        _edit(keyless[1], kind)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    status, row = _cert_verify(capsys, keyless)
    assert status == 1 and row["code"] == code, row


def test_a_manifest_out_of_name_order_fails(keyless, capsys) -> None:
    tmp_path, model, fulcio, log, *_ = keyless
    doc = cert_bundle(payload_for(model, reorder=True), fulcio, log)
    bundle = write_json(tmp_path / "reordered.json", doc)
    code, row = _cert_verify(capsys, keyless, bundle=bundle)
    assert code == 1 and row["code"] == "oms-cert.unordered", row


def test_the_verified_time_is_the_injected_clock(keyless, capsys) -> None:
    row = _cert_verify(capsys, keyless, now="2199-12-31T23:59:59Z")[1]
    integrated = dt.datetime.strptime(row["integrated_time"], "%Y-%m-%dT%H:%M:%SZ")
    assert row["verified_at"] == "2199-12-31T23:59:59Z" and integrated.year < 2199


def test_a_bundle_inside_the_model_is_not_silently_left_out(keyless, capsys) -> None:
    """Only the signed ignore_paths may leave a file out; the bundle path is not one."""
    tmp_path, model, fulcio, log, *_ = keyless
    inside = write_json(model / "model.sig", cert_bundle(payload_for(model), fulcio, log))
    code, row = _cert_verify(capsys, keyless, bundle=inside)
    assert code == 1 and row["code"] == "oms-cert.extra-file", row


def test_signed_ignore_paths_are_reported(keyless, capsys) -> None:
    tmp_path, model, fulcio, log, *_ = keyless
    doc = _oms_sign.statement(model.name, _oms.digest_dir(model), ["model.sig"])
    signed = cert_bundle(_oms_sign.payload_bytes(doc), fulcio, log)
    inside = write_json(model / "model.sig", signed)
    code, row = _cert_verify(capsys, keyless, bundle=inside)
    assert code == 0 and row["ignore_paths"] == ["model.sig"], row
    inside.unlink()
    assert _cert_verify(capsys, keyless)[1]["ignore_paths"] == []
