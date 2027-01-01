"""Key files as a user meets them: what was written, and a public key never taken for a seed."""

from __future__ import annotations

import base64
import hashlib
from argparse import Namespace
from pathlib import Path

import pytest

from opentine import _ci_gate, cli
from opentine._signing_keys import SignatureError, ed25519_private_from_file
from opentine.graph import Run, RunStatus, StepKind
from opentine.remote._serve_admission import serve_admission


@pytest.fixture(autouse=True)
def room(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("OPENTINE_KEY_PASSPHRASE", "pw")
    monkeypatch.delenv("OPENTINE_KEY_KEYRING", raising=False)
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _tine(capsys, *argv: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    return code, *capsys.readouterr()


def _key(capsys, name: str) -> str:
    """Generate key *name*; its fingerprint, from the public bytes."""
    assert _tine(capsys, "key", "generate", "--output", name, "--unencrypted")[0] == 0
    public = bytes.fromhex(Path(f"{name}.pub").read_text(encoding="ascii"))
    return "sha256:" + hashlib.sha256(public).hexdigest()


def _run(name: str = "a.tine") -> None:
    run = Run(id="r", model_info="m", user_prompt="p")
    run.add_step(StepKind.done, {"text": "done"})
    run.status = RunStatus.completed
    run.save(name)


def test_key_generate_says_where_the_key_went(capsys):
    code, out, _ = _tine(capsys, "key", "generate", "--output", "k")
    assert code == 0
    assert "Wrote the encrypted private key to k\n" in out
    assert "Wrote the public key to k.pub\n" in out
    public = Path("k.pub").read_text(encoding="ascii").strip()
    assert "key id sha256:" + hashlib.sha256(bytes.fromhex(public)).hexdigest() in out
    code, out, _ = _tine(capsys, "key", "generate", "--output", "old", "--unencrypted")
    assert "Wrote the unencrypted private key to old\n" in out
    assert Path("old").read_text(encoding="ascii").strip() not in out
    code, out, _ = _tine(capsys, "key", "generate", "--agent", "coder")
    assert code == 0 and "coder.key" in out and "coder.pub" in out


def test_messages_have_no_stray_backslash(monkeypatch, capsys):
    monkeypatch.delenv("OPENTINE_KEY_PASSPHRASE")
    code, _, err = _tine(capsys, "key", "generate", "--output", "k")
    assert code == 1 and "'opentine[keyring]'" in err
    Path("roles.toml").write_text("version = 2\n", encoding="utf-8")
    code, out, _ = _tine(capsys, "key", "lint", "--policy", "roles.toml")
    assert code == 1 and "only a [roles] table" in out


def test_key_encrypt_refuses_a_public_key(capsys):
    _key(capsys, "k")
    before = Path("k.pub").read_bytes()
    code, _, err = _tine(capsys, "key", "encrypt", "k.pub")
    assert code == 1 and "k.pub is a public key" in err
    assert Path("k.pub").read_bytes() == before
    assert _tine(capsys, "key", "encrypt", "k")[0] == 0


def test_key_show_reads_a_pub_file_as_the_public_key(capsys):
    fingerprint = _key(capsys, "k")
    for name in ("k", "k.pub", "file:k.pub"):
        code, out, err = _tine(capsys, "key", "show", name)
        assert code == 0 and fingerprint in out
        assert "plaintext" not in err


def test_a_pub_file_is_never_loaded_as_a_signing_key(capsys):
    _key(capsys, "k")
    with pytest.raises(SignatureError, match="is a public key"):
        ed25519_private_from_file("k.pub")


def test_delegation_verify_refuses_a_revoked_key(capsys):
    _key(capsys, "root")
    _key(capsys, "leaf")
    grant = ("--to", "leaf.pub", "--agent", "coder", "--action", "Bash", "--output", "c.json")
    assert _tine(capsys, "key", "delegate", "root", *grant)[0] == 0
    verify = ("key", "delegation", "verify", "c.json", "--signer", "leaf.pub")
    assert _tine(capsys, *verify)[0] == 0
    assert _tine(capsys, "key", "revoke", "root.pub")[0] == 0
    code, _, err = _tine(capsys, *verify)
    assert code == 4 and "delegation.revoked" in err


def test_signing_with_a_private_key_file_as_hmac_is_refused(monkeypatch, capsys):
    assert _tine(capsys, "key", "generate", "--output", "signing.key")[0] == 0
    _run()
    before = Path("a.tine").read_bytes()
    code, _, err = _tine(capsys, "trust", "sign", "a.tine", "--key-file", "signing.key")
    assert code == 1 and "--algorithm ed25519 --ed25519-key-file" in " ".join(err.split())
    assert Path("a.tine").read_bytes() == before
    monkeypatch.setenv("SECRET", Path("signing.key").read_text(encoding="ascii"))
    assert _tine(capsys, "trust", "sign", "a.tine", "--key-env", "SECRET")[0] == 1
    good = ("--algorithm", "ed25519", "--ed25519-key-file", "signing.key")
    assert _tine(capsys, "trust", "sign", "a.tine", *good)[0] == 0
    assert _tine(capsys, "verify", "a.tine", "--pubkey", "signing.key.pub")[0] == 0


def test_a_missing_agent_key_names_the_command_that_makes_it(capsys):
    _run()
    export = ("export", "a.tine", "--format", "intoto", "--agent", "me", "--output", "o.jsonl")
    code, _, err = _tine(capsys, *export)
    assert code == 1 and "no agent key named 'me'" in err
    assert "tine key generate --agent me" in " ".join(err.split())
    assert _tine(capsys, "key", "generate", "--agent", "me")[0] == 0
    assert _tine(capsys, *export)[0] == 0


def test_the_ci_gate_reads_a_hex_pub_file_and_refuses_a_malformed_one(room, capsys):
    _key(capsys, "k")
    raw = bytes.fromhex(Path("k.pub").read_text(encoding="ascii"))
    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=")
    for body in (raw, encoded, raw.hex().encode() + b"\n", raw.hex().upper().encode() + b"\r\n"):
        (room / "gate.pub").write_bytes(body)
        assert _ci_gate.public_key_bytes("gate.pub") == raw
    for body in (raw.hex()[:-2].encode(), encoded[:-4], b""):
        (room / "gate.pub").write_bytes(body)
        with pytest.raises(ValueError, match="not an Ed25519 public key"):
            _ci_gate.public_key_bytes("gate.pub")


def test_locate_on_an_unsigned_run_has_no_signature_to_locate(capsys):
    _key(capsys, "k")
    _run()
    args = ("verify", "a.tine", "--offline", "--pubkey", "k.pub", "--locate", "--strict")
    code, out, err = _tine(capsys, *args)
    text = " ".join((out + err).split())
    assert code != 0 and "signature.unsigned" in text
    assert "locate.signature" not in text and "no signature, so there is none to locate" in text


def test_an_unencrypted_private_key_is_refused_as_hmac_beside_its_public_key(capsys):
    _run()
    _key(capsys, "plain")
    assert _tine(capsys, "key", "generate", "--output", "a.key", "--pub", "a.pub",
                 "--unencrypted")[0] == 0  # fmt: skip
    for name in ("plain", "a.key"):
        code, _, err = _tine(capsys, "trust", "sign", "a.tine", "--key-file", name)
        assert code == 1 and "--algorithm ed25519 --ed25519-key-file" in " ".join(err.split())
    assert _tine(capsys, "key", "generate", "--hmac", "--output", "shared")[0] == 0
    Path("shared.pub").write_bytes(Path("plain.pub").read_bytes())  # another key's
    assert _tine(capsys, "trust", "sign", "a.tine", "--key-file", "shared")[0] == 0


def test_the_server_refuses_a_public_key_as_its_signing_key(capsys):
    _key(capsys, "k")
    assert _tine(capsys, "key", "generate", "--output", "locked")[0] == 0
    Path("copy").write_bytes(Path("k.pub").read_bytes())
    Path("copy.pub").write_bytes(Path("k.pub").read_bytes())
    for name in ("k.pub", "copy"):
        with pytest.raises(SystemExit, match="--vsa-signing-key: .* is a public key"):
            serve_admission(Namespace(vsa_dir="v", vsa_signing_key=name))
    for name in ("k", "locked"):  # a seed, and an encrypted key with its passphrase set
        keys = serve_admission(Namespace(vsa_dir="v", vsa_signing_key=name)).capabilities()
        public = bytes.fromhex(Path(f"{name}.pub").read_text(encoding="ascii"))
        encoded = base64.urlsafe_b64encode(public).rstrip(b"=").decode()
        assert keys["keys"][0]["public_key"] == encoded
