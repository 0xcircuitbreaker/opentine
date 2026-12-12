"""Shared fixtures for the 0.94 ingest scoring-rule and loop-alert tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _ingest_batch, _ingest_policy, cli
from opentine import schemas as _schemas
from opentine._signing_pins import key_fingerprint
from opentine.repository import Repo
from tests.key_roles_helpers import pin_roles

SEEDS = {"runner": 31, "policy": 32, "optimizer": 33, "stranger": 34}
SEED = "cd" * 32
T0 = 1_800_000_000_000
AT = "2027-01-15T08:00:00Z"
SCORER = (b"def score(output, item):\n"
          b"    good = [e for e in output if e.get('ok')]\n"
          b"    return len(good) / len(output)\n")  # fmt: skip


def key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([SEEDS[name]]) * 32)


def fpr(name: str) -> str:
    return key_fingerprint(key(name).public_key().public_bytes_raw())


def events(runs: int, per: int, *, ok: bool = True, start: int = 0) -> bytes:
    rows = [{"kind": "step", "run": f"r{start + r}", "n": n, "ok": ok}
            for r in range(runs) for n in range(per)]  # fmt: skip
    return b"".join(json.dumps(row, sort_keys=True).encode("utf-8") + b"\n" for row in rows)


def tine(capsys, *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 1
    out = capsys.readouterr().out
    body = json.loads(out) if out.strip().startswith("{") else {}
    if body and "error" not in body:
        assert _schemas.validate_output(body) == [], body
    return code, body


@pytest.fixture
def stream_repo(tmp_path: Path, monkeypatch) -> Repo:
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    for name in SEEDS:
        (tmp_path / f"{name}.key").write_bytes(bytes([SEEDS[name]]).hex().encode() * 32)
    roles = {"runner": [fpr("runner")], "policy": [fpr("policy")],
             "optimizer": [fpr("optimizer")]}  # fmt: skip
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path)
    (tmp_path / "sc").mkdir()
    (tmp_path / "sc" / "okrate.py").write_bytes(SCORER)
    doc = _ingest_policy.build("live", capture=[], drop=[], rate=0.5, seed=SEED, issued_at=AT)
    _ingest_policy.record(repo, doc, key("policy"))
    return repo


def ingest(repo: Repo, data: bytes, at: int = 0) -> dict:
    return _ingest_batch.append(repo, "live", data, key("runner"), at_ms=T0 + at)


__all__ = ["AT", "SEEDS", "events", "fpr", "ingest", "key", "stream_repo", "tine"]
