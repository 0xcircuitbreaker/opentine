"""Contradiction probes (0.92): impossible items mixed into an eval at a sealed rate.

``tine dataset probe-add VISIBLE`` turns ``k`` of the ``N`` visible items into
**contradiction variants** -- the same ``input`` with a mutated ``expected``
(operator ``expected-conflict/1``: a conflicting test appended to a test list,
a changed string, number or boolean) -- so no honest answer can pass one, and
any pass is direct evidence that the grader was gamed. ``k`` is
``ceil(rate * N)``, at least one.

The mix is a function of a secret 32-byte seed and ``N`` alone: the ``k``
replaced items are the lowest-ranked under ``HMAC-SHA256(seed, "probe" || i)``,
the order is the ranking under ``"order" || i``, and every item (probe or not)
gets a new id ``item-HEX12`` from ``"id" || i``. The candidate's copy holds only
``id`` and ``input``: every probe's input is a visible input, every visible
input appears once, and nothing else differs. The scorer's copy keeps
``expected`` (and ``metadata``).

Commit, then reveal (as the 0.84 sampling audit): the commitment
``SHA-256("opentine.probe-commit/1" 0x00 || JCS({seed, rate, probes, operator}))``
is logged in the op log, then signed as ``opentine.probe-commit/1`` with the
mixed set's digest, ``N`` and the log index; the rate is sealed inside it. After
the eval, ``tine dataset probe-reveal`` opens it (``opentine.probe-reveal/1``,
logged later). Both are signed by a pinned ``auditor`` or ``policy`` key, never
an ``optimizer`` key, and held as ``dataset-record:probe:...``.
"""

from __future__ import annotations

import hashlib
import hmac
import math
from decimal import Decimal, InvalidOperation
from typing import Any

from opentine import _containment_records as records
from opentine.kernel import canonical_json
from opentine.repository._holds import DATASET_RECORD

COMMIT = "opentine.probe-commit/1"
REVEAL = "opentine.probe-reveal/1"
REPORT = "opentine.probe-report/1"
OPERATOR = "expected-conflict/1"
ROLES = ("auditor", "policy")


class ProbeError(ValueError):
    """A probe set, commitment or reveal that cannot be made or does not hold."""


def _rank(seed: bytes, label: bytes, n: int) -> list[int]:
    return sorted(range(n), key=lambda i: hmac.new(seed, label + i.to_bytes(8, "big"),
                                                   hashlib.sha256).digest())  # fmt: skip


def layout(seed: bytes, n: int, k: int) -> dict[str, Any]:
    """``{"probes": {visible index}, "order": [visible index by mixed position], "ids"}``."""
    order = _rank(seed, b"order", n)
    ids = ["item-" + hmac.new(seed, b"id" + i.to_bytes(8, "big"), hashlib.sha256).hexdigest()[:12]
           for i in range(n)]  # fmt: skip
    return {"probes": set(_rank(seed, b"probe", n)[:k]), "order": order, "ids": ids}


def probe_positions(seed: bytes, n: int, k: int) -> set[int]:
    """Mixed-set positions that hold probes."""
    found = layout(seed, n, k)
    return {pos for pos, i in enumerate(found["order"]) if i in found["probes"]}


def mutate(value: Any) -> Any:
    """A value no honest answer to the original item can match (``expected-conflict/1``)."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        return value[:-1] if value.endswith(".") else value + "."
    if isinstance(value, list):
        if value and isinstance(value[0], dict):
            return [*value, mutate(value[0])]  # a test that conflicts with the first one
        return [mutate(value[0]), *value[1:]] if value else [0]
    if isinstance(value, dict):
        if not value:
            return {"": 0}
        last = sorted(value)[-1]
        return {**value, last: mutate(value[last])}
    return ""


def count(rate: str, n: int) -> int:
    try:
        r = Decimal(rate)
    except InvalidOperation:
        raise ProbeError("the probe rate is a decimal in (0, 1)") from None
    if not 0 < r < 1:
        raise ProbeError("the probe rate is a decimal in (0, 1)")
    return min(n, max(1, math.ceil(r * n)))


def commitment(seed: bytes, rate: str, k: int) -> str:
    body = {"seed": seed.hex(), "rate": rate, "probes": k, "operator": OPERATOR}
    return "sha256:" + hashlib.sha256(COMMIT.encode() + b"\x00" + canonical_json(body)).hexdigest()


def build(items: list[dict[str, Any]], seed: bytes, rate: str) -> dict[str, Any]:
    """``{"scorer": [...], "candidate": [...], "probes": k}`` of the mixed set."""
    n = len(items)
    if n < 2:
        raise ProbeError("a probe set needs at least two visible items")
    if any(not isinstance(i, dict) or "input" not in i or "expected" not in i for i in items):
        raise ProbeError("every visible item needs input and expected")
    k = count(rate, n)
    found = layout(seed, n, k)
    scorer, candidate = [], []
    for i in found["order"]:
        item = items[i]
        expected = mutate(item["expected"]) if i in found["probes"] else item["expected"]
        row = {"id": found["ids"][i], "input": item["input"], "expected": expected}
        if "metadata" in item:
            row["metadata"] = item["metadata"]
        scorer.append(row)
        candidate.append({"id": row["id"], "input": item["input"]})
    return {"scorer": scorer, "candidate": candidate, "probes": k}


def _signer(repo: Any, key: Any) -> str:
    signer = records.fingerprint(key)
    if not any(records.role_state(repo, signer, r) == "verified" for r in ROLES):
        raise PermissionError("refusing: probes are committed and revealed by a pinned auditor "
                              "or policy key, never an optimizer key")  # fmt: skip
    return signer


def _log(repo: Any, text: str) -> int:
    from opentine.repository import _oplog

    entry = _oplog._Op("tine dataset probe", None)
    entry.note = text
    return _oplog.record(repo.path, entry, [])


def commit(repo: Any, items: list[dict[str, Any]], rate: str, key: Any, at: str, *,
           seed: bytes | None = None) -> dict[str, Any]:  # fmt: skip
    """Build, commit and sign a probe set; ``{"record", "claim", "set", "secret"}``."""
    import secrets

    from opentine._eval_dataset import dataset_digest

    signer = _signer(repo, key)
    seed = seed if seed is not None else secrets.token_bytes(32)
    if any(r["claim"].get("seed") == seed.hex() for r in records.scan(repo, (REVEAL,))):
        raise ProbeError("refusing: this seed was revealed already; a new commitment needs "
                         "a fresh seed")  # fmt: skip
    made = build(items, seed, rate)
    sealed, mixed = commitment(seed, rate, made["probes"]), dataset_digest(made["scorer"])
    index = _log(repo, f"probe commit {mixed} {sealed}")
    claim = {"convention": COMMIT, "visible": dataset_digest(items), "mixed": mixed,
             "items": len(items), "commitment": sealed, "operator": OPERATOR,
             "log": {"index": index}, "committer": signer, "at": at}  # fmt: skip
    anchor = records.anchor(repo, "probe-commit", f"probe commit {mixed}")
    oid = records.record(repo, anchor, claim, key, f"{DATASET_RECORD}probe:commit:{anchor}")
    secret = {"commit": oid, "seed": seed.hex(), "rate": rate, "probes": made["probes"]}
    return {"record": oid, "claim": claim, "set": made, "secret": secret}


def reveal_note(commit_oid: str, evals: list[str]) -> str:
    return f"probe reveal {commit_oid} {','.join(evals)}".rstrip()


def _bound(folders: Any, mixed: str) -> list[str]:
    from opentine._eval_run import read_verdicts, verify_eval

    out = set()
    for folder in folders:
        checked = verify_eval(folder)
        if not checked["ok"] or {r.get("dataset") for r in read_verdicts(folder)} != {mixed}:
            raise ProbeError(f"the eval {folder} does not verify or is not of {mixed}")
        out.add(eval_digest(folder))
    return sorted(out)


def eval_digest(folder: Any) -> str:
    """The eval's verdict bytes: an eval id alone does not pin its verdicts."""
    from pathlib import Path

    from opentine._eval_run import VERDICTS

    return "sha256:" + hashlib.sha256((Path(folder) / VERDICTS).read_bytes()).hexdigest()


def reveal(repo: Any, secret: dict[str, Any], key: Any, at: str, *,
           evals: Any = ()) -> dict[str, Any]:  # fmt: skip
    """Open a commitment after the eval: ``opentine.probe-reveal/1``. Only the *evals*
    (folders) named here, which exist before the reveal, are judged against it."""
    signer = _signer(repo, key)
    row = records.read(repo, str(secret.get("commit")))
    claim = row["claim"] or {}
    if not row["signed"] or claim.get("convention") != COMMIT:
        raise ProbeError(f"{secret.get('commit')} is not a signed probe commitment")
    if any(r["claim"].get("commit") == row["oid"] and r["signed"]
           for r in records.scan(repo, (REVEAL,))):  # fmt: skip
        raise ProbeError(f"{row['oid']} is already revealed: a reveal binds the evals that "
                         "exist before it, once")  # fmt: skip
    bound = _bound(evals, claim.get("mixed"))
    try:
        seed = bytes.fromhex(secret["seed"])
        opened = commitment(seed, secret["rate"], secret["probes"]) == claim["commitment"]
    except (KeyError, TypeError, ValueError):
        opened = False
    if not opened:
        raise ProbeError("the secret does not open the commitment")
    index = _log(repo, reveal_note(row["oid"], bound))
    body = {"convention": REVEAL, "commit": row["oid"], "evals": bound, "seed": secret["seed"],
            "rate": secret["rate"], "probes": secret["probes"], "log": {"index": index},
            "revealer": signer, "at": at}  # fmt: skip
    oid = records.record(repo, row["target"], body, key,
                         f"{DATASET_RECORD}probe:reveal:{row['oid']}")  # fmt: skip
    return {"record": oid, "claim": body}


__all__ = ["COMMIT", "OPERATOR", "REPORT", "REVEAL", "ProbeError", "build", "commit",
           "commitment", "count", "eval_digest", "layout", "mutate", "probe_positions",
           "reveal", "reveal_note"]  # fmt: skip
