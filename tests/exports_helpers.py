"""Shared fixtures for the 0.95 standard-export tests (deterministic, offline)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import opentine.cli as cli
from opentine.graph import Run, RunStatus, StepKind
from opentine.intoto import PAYLOAD_TYPE, pae
from opentine.repository import Repo
from tests.key_roles_helpers import pin_roles
from tests.promote_helpers import AT, fingerprint, make_eval

SEEDS = {"runner": "a1" * 32, "runner2": "a2" * 32, "optimizer": "0f" * 32,
         "scorer": "5c" * 32, "stranger": "99" * 32}  # fmt: skip


def key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEEDS[name]))


def world(tmp_path: Path, monkeypatch, *, pin: bool = True, extra: dict | None = None) -> Repo:
    """A repository at ``tmp_path/r`` pinning two runners, a scorer and an optimizer."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "RUNS_DIR", tmp_path / ".tine_runs")
    repo = Repo.init(tmp_path / "r")
    roles = {"runner": [fingerprint(SEEDS["runner"]), fingerprint(SEEDS["runner2"])],
             "scorer": [fingerprint(SEEDS["scorer"])],
             "optimizer": [fingerprint(SEEDS["optimizer"])]}  # fmt: skip
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    if pin:
        pin_roles(repo.path, extra=extra)
    for name in SEEDS:
        (tmp_path / f"{name}.key").write_bytes(SEEDS[name].encode("ascii"))
    return repo


def run_file(tmp_path: Path, name: str = "run.tine", parent: str | None = None) -> Path:
    run = Run(id=name.split(".")[0], model_info="local:m", user_prompt="fix the parser")
    run.add_step(StepKind.model, {"prompt": "fix"}, {"text": "patched"}, model_info="local:m")
    run.add_step(StepKind.done, {}, {"text": "patched"})
    run.status = RunStatus.completed
    if parent:
        run.metadata["forked_from"] = parent
    path = tmp_path / name
    run.save(path)
    return path


def an_eval(out: Path, run: str, passing=lambda i: True, n: int = 4) -> Path:
    return make_eval(out, run, passing, n=n, signer=SEEDS["scorer"])


def tine(capsys, *argv: str) -> tuple[int, str, str]:
    code = 0
    try:
        cli.main(list(argv))
    except SystemExit as exc:
        code = int(exc.code or 0)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def statement_of(envelope_line: bytes | str) -> dict:
    envelope = json.loads(envelope_line)
    return json.loads(base64.b64decode(envelope["payload"]))


def resign(statement: dict, signer: Ed25519PrivateKey) -> bytes:
    """A forger's envelope: *statement* signed by *signer* (canonical line)."""
    from opentine._export_dsse import envelope_bytes, sign

    return envelope_bytes(sign(statement, signer))


def tamper(envelope_line: bytes, statement: dict) -> bytes:
    """The original signature over another payload (an edited statement)."""
    envelope = json.loads(envelope_line)
    envelope["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    return (json.dumps(envelope) + "\n").encode("utf-8")


__all__ = ["AT", "PAYLOAD_TYPE", "SEEDS", "an_eval", "key", "pae", "resign", "run_file",
           "statement_of", "tamper", "tine", "world"]  # fmt: skip
