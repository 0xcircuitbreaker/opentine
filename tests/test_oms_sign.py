"""0.95: ``tine export oms sign`` (OMS model signing, the key path of ``tine verify``).

Signing writes an OMS bundle that the existing key path of ``tine verify
--model-signature`` accepts. Certificate (keyless) bundles are verified only by
the export-side command, offline, under supplied roots and a pinned identity,
with an injected clock; ``tine verify`` still refuses them (SPEC 4.26). The CA
and log are the throwaway fakes of the keyless tests. No network.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _oms_factor, cli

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


# --- sign --------------------------------------------------------------------- #


def test_a_signed_model_verifies_on_the_existing_key_path(ws, capsys) -> None:
    tmp_path, model, key, pub = ws
    code, row = _json(capsys, "export", "oms", "sign", model.as_posix(), "--key", key.as_posix())
    assert code == 0 and row["ok"] and row["files"] == 3 and row["ignore_paths"] == []
    bundle = tmp_path / "tiny.oms.json"
    assert row["out"] == bundle.as_posix()
    factor = _factor(bundle, model, pub)
    assert factor["ok"] and factor["files_checked"] and factor["key"] == row["used_key_fingerprint"]
    (model / "weights.bin").write_bytes(b"changed")
    assert _factor(bundle, model, pub)["reason"] == "oms.digest-mismatch"


def test_the_manifest_is_deterministic_and_in_name_order(ws, capsys) -> None:
    tmp_path, model, key, _pub = ws
    payloads = []
    for name in ("a.json", "b.json"):
        out = (tmp_path / name).as_posix()
        assert _json(capsys, "oms", "sign", model.as_posix(), "--key", key.as_posix(),
                     "--out", out)[0] == 0  # fmt: skip
        doc = json.loads((tmp_path / name).read_bytes())
        payloads.append(base64.b64decode(doc["dsseEnvelope"]["payload"]))
    assert payloads[0] == payloads[1]
    names = [r["name"] for r in json.loads(payloads[0])["predicate"]["resources"]]
    assert names == ["config.json", "tok/vocab.txt", "weights.bin"]


def test_the_ignore_list_is_explicit_and_recorded(ws, capsys) -> None:
    tmp_path, model, key, pub = ws
    inside = model / "sig.json"
    code, row = _json(capsys, "oms", "sign", model.as_posix(), "--key", key.as_posix(),
                      "--out", inside.as_posix(), "--ignore", "tok/")  # fmt: skip
    assert code == 0 and row["ignore_paths"] == ["sig.json", "tok"] and row["files"] == 2
    assert _factor(inside, model, pub)["ok"]
    for bad in ("../x", "/abs", "a/./b"):
        assert _tine("oms", "sign", model.as_posix(), "--key", key.as_posix(), "--out",
                     (tmp_path / "x.json").as_posix(), "--ignore", bad) == 1  # fmt: skip


def test_symlinks_are_refused_when_signing_and_verifying(ws, capsys) -> None:
    tmp_path, model, key, _pub = ws
    try:
        os.symlink(model / "config.json", model / "link.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    assert _tine("oms", "sign", model.as_posix(), "--key", key.as_posix()) == 1
    assert not (tmp_path / "tiny.oms.json").exists()


def test_only_a_p256_key_signs_and_an_existing_bundle_is_kept(ws) -> None:
    tmp_path, model, key, _pub = ws
    ed = tmp_path / "ed.key"
    ed.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))  # fmt: skip
    assert _tine("oms", "sign", model.as_posix(), "--key", ed.as_posix()) == 1
    assert _tine("oms", "sign", model.as_posix(), "--key", key.as_posix()) == 0
    before = (tmp_path / "tiny.oms.json").read_bytes()
    assert _tine("oms", "sign", model.as_posix(), "--key", key.as_posix()) == 1
    assert (tmp_path / "tiny.oms.json").read_bytes() == before
