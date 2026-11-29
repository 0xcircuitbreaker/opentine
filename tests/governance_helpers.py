"""Shared world for the 0.96 safety-case, threshold and continue-decision tests.

A repository with pinned roles (policy, eval, three approvers, an optimizer that
also records the lineage), a lineage folder of generations 0 and 1 in loop
``ref``, a threshold entry, a determination for generation 1 that does not
cross, an eval-signed evidence record, and a case document over them. Every
time comes from :data:`T0` plus a fixed offset (an injected clock).
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from opentine import _case, _threshold
from opentine import _containment_records as records
from opentine._lineage import record as lineage_record
from opentine._signing_pins import key_fingerprint
from opentine.repository import Repo
from tests.key_roles_helpers import pin_roles

SEEDS = {"policy": 11, "eval": 12, "a1": 13, "a2": 14, "a3": 15, "optimizer": 16,
         "stranger": 17}  # fmt: skip
T0 = datetime(2027, 3, 1, 9, 0, tzinfo=UTC).timestamp()
RUNS = ["run:sha256:" + c * 64 for c in "abcd"]
LIMIT = {"eval": "ai-rnd-suite", "metric": "solve_rate", "op": ">=", "value": "0.5"}


def key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([SEEDS[name]]) * 32)


def fpr(name: str) -> str:
    return key_fingerprint(key(name).public_key().public_bytes_raw())


def rfc(seconds: float) -> str:
    return records.rfc3339(seconds)


def pin(repo, extra: dict | None = None) -> None:
    roles = {"policy": [fpr("policy")], "eval": [fpr("eval")],
             "approver": sorted(fpr(a) for a in ("a1", "a2", "a3")),
             "optimizer": [fpr("optimizer")]}  # fmt: skip
    text = "version = 1\n[roles]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in roles.items())
    (repo.path / "key-roles.toml").write_bytes(text.encode("utf-8"))
    pin_roles(repo.path, extra=extra)


def art(n: int) -> dict[str, str]:
    import hashlib

    return {"code_tree": "sha256:" + hashlib.sha256(f"case-tree-{n}".encode()).hexdigest()}


def add_generation(world: dict, n: int) -> str:
    """Record variant *n* (a child of variant n-1) in loop ``ref``."""
    parents = [world["variants"][n - 1]] if n else []
    found = lineage_record(key("optimizer"), run=RUNS[n], artifacts=art(n), store=world["lineage"],
                           parents=parents, loop="ref", at=rfc(T0))  # fmt: skip
    world["variants"].append(found["variant"])
    return found["variant"]


def evidence(repo, variant: str, generation: int, signer: str = "eval") -> str:
    claim = {"convention": "opentine.example-evidence/1", "variant": variant,
             "generation": generation, "at": rfc(T0)}  # fmt: skip
    anchor = records.anchor(repo, "example-evidence", variant)
    return records.record(repo, anchor, claim, key(signer), "governance:test:" + variant[7:23])


def document(world: dict, **changes) -> dict:
    v = world["variants"][1]
    doc = {
        "version": 1,
        "title": "Generation 1 stays below the AI R&D threshold",
        "binds": {"lineage": "ref", "generation": 1, "variant": v},
        "nodes": [
            {"id": "G", "type": "claim", "text": "below the threshold", "supported_by": ["A"]},
            {"id": "A", "type": "argument", "text": "determined below the limit",
             "supported_by": ["E1", "E2"]},
            {"id": "E1", "type": "evidence", "text": "determination", "record": world["det"],
             "binds": {"variant": v, "generation": 1}, "role": "policy"},
            {"id": "E2", "type": "evidence", "text": "eval record", "record": world["ev"],
             "binds": {"variant": v, "generation": 1}, "role": None},
        ],
        "defeaters": [{"id": "D1", "kind": "threshold", "threshold": "ai-rnd"},
                      {"id": "D2", "kind": "generation"}],
        "update_within_hours": 72,
    }  # fmt: skip
    doc = copy.deepcopy(doc)
    doc.update(changes)
    return doc


def verify(world: dict, oid: str | None = None, now: float = T0 + 3600, **kw) -> dict:
    return _case.verify(world["repo"], oid or world["case"], now=now, root=world["root"],
                        folder=world["lineage"], **kw)  # fmt: skip


@pytest.fixture(name="world")
def world_fixture(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    repo = Repo.init(tmp_path / "r")
    for name, seed in SEEDS.items():
        (tmp_path / f"{name}.key").write_bytes(bytes([seed]).hex().encode() * 32)
    pin(repo)
    w = {"repo": repo, "root": tmp_path / "r", "lineage": tmp_path / "r" / ".tine" / "lineage",
         "variants": []}  # fmt: skip
    add_generation(w, 0), add_generation(w, 1)
    w["entry"] = _threshold.add(repo, key("policy"), threshold="ai-rnd", revision=1,
                                framework="example-framework", version="3.0", tier="AI R&D-4",
                                limit=LIMIT, now=T0)  # fmt: skip
    w["det"] = _threshold.determine(repo, key("policy"), threshold="ai-rnd", lineage="ref",
                                    generation=1, variant=w["variants"][1], observed="0.31",
                                    evidence=[], now=T0 + 60)  # fmt: skip
    w["ev"] = evidence(repo, w["variants"][1], 1)
    w["case"], w["digest"] = _case.create(repo, key("policy"), document(w), now=T0 + 120)
    return w


__all__ = ["LIMIT", "RUNS", "SEEDS", "T0", "add_generation", "document", "evidence", "fpr",
           "key", "pin", "rfc", "verify", "world_fixture"]  # fmt: skip
