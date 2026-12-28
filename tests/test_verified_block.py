"""A verdict rests on one signature block: pins, key windows and times follow that block.

A v4 run may store several blocks. Every caller that names the signer, checks a
pin, applies the key lifecycle or dates the signature must mean the block that
verified, wherever it stands in the list.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from opentine import Run, RunStatus, cli
from opentine import _timestamp_sidecar as sidecar
from opentine._artifact_io import read_artifact_json
from opentine._key_lifecycle import save_registry, stamp
from opentine._offline_guard import no_network
from opentine._signing_keys import generate_ed25519
from opentine._signing_pins import key_fingerprint
from opentine._signing_v4 import sign_artifact_v4
from opentine.kernel import canonical_json
from tests.test_timestamp_offline import NOW, _tine, pki, token

HOUR = timedelta(hours=1)


class Key:
    def __init__(self, where: Path, name: str):
        self.private, self.public = generate_ed25519()
        self.path, self.pub = where / name, where / f"{name}.pub"
        self.path.write_text(self.private, encoding="ascii")
        self.pub.write_text(self.public, encoding="ascii")
        self.fpr = key_fingerprint(bytes.fromhex(self.public))


@pytest.fixture
def room(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("OPENTINE_FORMAT", "4")
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def tine(monkeypatch, *argv) -> int:
    with no_network():
        return _tine(monkeypatch, *(str(a) for a in argv))


def _run(path: Path, name: str = "r1") -> dict:
    Run(id=name, model_info="mock", status=RunStatus.completed).save(path)
    return {**read_artifact_json(path), "signatures": []}


def _block(data: dict, key: Key, **header) -> dict:
    return sign_artifact_v4(data, key.private, algorithm="ed25519", **header)


def _write(path: Path, data: dict, *blocks: dict) -> None:
    path.write_bytes(canonical_json({**data, "signatures": list(blocks)}))


def _idle(block: dict, public: str) -> dict:
    """A block that names *public* and does not verify."""
    return {**block, "public_key": public, "value": "00" * 64}


@pytest.fixture
def mixed(room):
    """A run whose first block names ``named`` and whose only valid block is ``other``'s."""
    named, other = Key(room, "named"), Key(room, "other")
    data = _run(room / "run.tine")
    good = _block(data, other)
    _write(room / "run.tine", data, _idle(good, named.public), good)
    return room, named, other


MODES = [(), ("--json",), ("--offline",), ("--offline", "--strict", "--json")]


@pytest.mark.parametrize("mode", MODES)
def test_a_pin_is_checked_against_the_block_that_verified(mixed, monkeypatch, mode):
    room, named, other = mixed
    assert tine(monkeypatch, "verify", "run.tine", "--pin", named.fpr, *mode) == 1
    assert tine(monkeypatch, "verify", "run.tine", "--pin", other.fpr, *mode) == 0


def test_the_reported_key_is_the_one_that_verified(mixed, monkeypatch, capsys):
    room, named, other = mixed
    assert tine(monkeypatch, "verify", "run.tine", "--trust-embedded-key", "--json") == 0
    assert json.loads(capsys.readouterr().out)["signature"]["key_fingerprint"] == other.fpr
    assert tine(monkeypatch, "verify", "run.tine", "--pin", other.fpr) == 0
    said = capsys.readouterr().out
    assert other.fpr in said and named.fpr not in said


def test_a_policy_pin_is_checked_against_the_block_that_verified(mixed, monkeypatch):
    room, named, other = mixed
    for name, key, code in (("a", named, 1), ("b", other, 0)):
        assert tine(monkeypatch, "trust", "policy", "set", name, "--pin", key.fpr) == 0
        assert tine(monkeypatch, "verify", "run.tine", "--policy", name) == code
        assert tine(monkeypatch, "verify", "run.tine", "--policy", name, "--offline") == code


def test_migrate_imports_only_under_the_pinned_block(mixed, monkeypatch):
    room, named, other = mixed
    assert _tine(monkeypatch, "init", "repo") == 0
    move = ("repo", "migrate", "--to-v3", "run.tine", "--repo", "repo")
    assert _tine(monkeypatch, *move, "--pin", named.fpr) != 0
    assert _tine(monkeypatch, *move, "--pin", other.fpr) == 0


def test_any_pinned_block_is_enough_whatever_its_place(room, monkeypatch):
    a, b = Key(room, "a"), Key(room, "b")
    data = _run(room / "run.tine")
    _write(room / "run.tine", data, _block(data, a), _block(data, b))
    assert tine(monkeypatch, "verify", "run.tine", "--pin", b.fpr) == 0
    assert tine(monkeypatch, "verify", "run.tine", "--pin", a.fpr) == 0


@pytest.mark.parametrize("mode", MODES)
def test_the_key_window_is_the_verified_blocks(mixed, monkeypatch, mode):
    room, named, other = mixed
    argv = ("verify", "run.tine", "--trust-embedded-key", *mode)
    save_registry({named.fpr: {"revoked_at": stamp(NOW)}})
    assert tine(monkeypatch, *argv) == 0
    save_registry({other.fpr: {"revoked_at": stamp(NOW)}})
    assert tine(monkeypatch, *argv) in (1, 4)


def test_a_good_block_carries_a_run_its_revoked_co_signer_cannot(room, monkeypatch, capsys):
    old, new = Key(room, "old"), Key(room, "new")
    data = _run(room / "run.tine")
    _write(room / "run.tine", data, _block(data, old), _block(data, new))
    save_registry({old.fpr: {"revoked_at": stamp(NOW)}})
    pins = ("--pin", old.fpr, "--pin", new.fpr)
    assert tine(monkeypatch, "verify", "run.tine", *pins, "--json") == 0
    assert json.loads(capsys.readouterr().out)["signature"]["key_fingerprint"] == new.fpr
    assert tine(monkeypatch, "verify", "run.tine", "--pin", old.fpr) == 4


# --------------------------------------------------------------------------- #
# The verified signing time belongs to one block
# --------------------------------------------------------------------------- #


def _stamped(room: Path, block: dict, when) -> None:
    ca, tsa, tsa_key = pki()
    (room / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    bound = sidecar.signature_bound(block)
    sidecar.attach(room / "run.tine", bound, token(bound.encode(), tsa, tsa_key, when=when))


def _offline(room: Path, monkeypatch, key: Key) -> tuple[int, dict]:
    code = tine(monkeypatch, "verify", "run.tine", "--offline", "--pubkey", key.pub,
                "--tsa-roots", "ca.pem", "--report", "r.json")  # fmt: skip
    return code, json.loads((room / "r.json").read_text("utf-8"))


def test_a_token_over_another_block_does_not_date_the_verified_one(room, monkeypatch):
    key = Key(room, "k")
    earlier = _run(room / "earlier.tine", "earlier")
    old = _block(earlier, key)
    data = _run(room / "run.tine")
    _write(room / "run.tine", data, _block(data, key, signed_at=stamp(NOW + 30 * HOUR)), old)
    _stamped(room, old, NOW)
    code, report = _offline(room, monkeypatch, key)
    assert code == 0 and "signing_time" not in report
    save_registry({key.fpr: {"revoked_at": stamp(NOW + HOUR)}})
    code, report = _offline(room, monkeypatch, key)
    states = {c["name"]: c["reason"] for c in report["checks"]}
    assert (code, states["key-lifecycle"]) == (1, "lifecycle.revoked-unverified-time")


@pytest.mark.parametrize("place", [0, 1])
def test_the_stamped_block_is_the_one_the_verdict_rests_on(room, monkeypatch, place):
    key = Key(room, "k")
    data = _run(room / "run.tine")
    blocks = [_block(data, key, key_id="one"), _block(data, key, key_id="two")]
    _write(room / "run.tine", data, *blocks)
    _stamped(room, blocks[place], NOW)
    save_registry({key.fpr: {"revoked_at": stamp(NOW + HOUR)}})
    code, report = _offline(room, monkeypatch, key)
    assert code == 0 and report["signing_time"].startswith(stamp(NOW)[:19])


def test_the_chain_reads_the_run_once(room, monkeypatch):
    """A file replaced during the report cannot pair two versions' checks."""
    from opentine import _artifact_held, _verify_timestamp

    key = Key(room, "k")
    data = _run(room / "run.tine")
    _write(room / "run.tine", data, _block(data, key))
    signed, plain = (room / "run.tine").read_bytes(), canonical_json(_run(room / "p.tine", "p"))
    real = _verify_timestamp.timestamp_checks

    def swap(*args):
        (room / "run.tine").write_bytes(plain)
        return real(*args)

    monkeypatch.setattr(_verify_timestamp, "timestamp_checks", swap)
    assert (
        tine(monkeypatch, "verify", "run.tine", "--offline", "--strict", "--pubkey", key.pub) == 0
    )
    assert (room / "run.tine").read_bytes() == plain != signed
    assert _artifact_held.held(room / "run.tine") is None
