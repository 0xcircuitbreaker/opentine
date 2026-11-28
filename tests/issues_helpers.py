"""Shared fixtures for the 0.94 issue, feedback and disjoint-eval tests (deterministic)."""

from __future__ import annotations

import json

from opentine.graph import Run, RunStatus, StepKind
from opentine.repository import Repo
from tests.key_roles_helpers import pin_roles
from tests.promote_helpers import fingerprint

AT = "2027-05-01T10:00:00Z"
SEEDS = {"reviewer": "e1" * 32, "curator": "c1" * 32, "optimizer": "01" * 32,
         "stranger": "51" * 32}  # fmt: skip


def world(tmp_path, monkeypatch, extra=None):
    """A repository whose trust bundle pins a reviewer, a curator and an optimizer key."""
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    roles = {r: [fingerprint(SEEDS[r])] for r in ("reviewer", "curator", "optimizer")}
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, extra=extra)
    return repo


def put_run(repo, prompt: str, answer: str = "done") -> str:
    run = Run(model_info="local:m", user_prompt=prompt)
    run.add_step(StepKind.model, {"prompt": prompt}, {"text": answer}, model_info="local:m")
    run.add_step(StepKind.done, {}, {"text": answer})
    run.status = RunStatus.completed
    return repo.put_run(run).run_id


def failing(repo, n: int = 4) -> list[str]:
    return [put_run(repo, f"refund-crash-case {i}: the refund tool times out",
                    "I could not process the refund") for i in range(n)]  # fmt: skip


__all__ = ["AT", "SEEDS", "failing", "put_run", "world"]
