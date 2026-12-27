"""Ingest scoring rules (0.94): ``opentine.ingest-rule/1`` and its verdicts.

A rule binds one scorer to one ingest stream. It is a claim convention: the
``value`` of an existing ``annotation`` on the stream's anchor blob (no new
kind)::

    {"convention": "opentine.ingest-rule/1", "name": NAME, "stream": S,
     "scorer": "python:FILE.py:FUNC", "closure": "sha256:..." | null,
     "policy": POLICY-ID, "policy_digest": "sha256:...", "from_seq": N,
     "floor": NUMBER | null, "max_drop": NUMBER | null, "issued_at": TIME}

The rule carries no seed and no rate of its own: what it scores is exactly
what the stream's signed sampling policy (``policy``, pinned by digest)
captured, from batch ``from_seq`` on. Every captured event belongs to one
**unit**: its ``run`` string when it names one (at most 128 characters), else
``event:INDEX``. Every unit of every batch is scored; none can be skipped or
picked, and ``tine ingest rule verify`` recomputes the unit set from the
signed batch. The scorer runs isolated (:mod:`opentine._scorer_isolated`).

The rule is signed by a pinned ``policy`` key that is not an ``optimizer``
key, the same keys that may sign the sampling policy. Each scored batch is one
``opentine.ingest-rule-verdict/1`` annotation (:mod:`opentine._ingest_rule_run`)
signed by a pinned ``runner`` key. Rules and verdicts are held under
``ingest-audit:`` targets, which ``tine repo hold release`` refuses.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from opentine import _ingest_holds, _ingest_policy
from opentine._ingest_policy import IngestError
from opentine.kernel import canonical_json

CONVENTION = "opentine.ingest-rule/1"
VERDICT = "opentine.ingest-rule-verdict/1"
HOLD_RULE = "ingest-audit:rule:"
HOLD_VERDICT = "ingest-audit:rule-verdict:"
NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SCORER = re.compile(r"^python:[^\x00-\x1f]{1,512}:[A-Za-z_][A-Za-z0-9_]{0,127}$")
PIN = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_UNIT = 128
_KEYS = ("convention", "name", "stream", "scorer", "closure", "policy", "policy_digest",
         "from_seq", "floor", "max_drop", "issued_at")  # fmt: skip


def _number(name: str, value: Any, *, positive: bool = False) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise IngestError(f"{name} is a finite number or null")
    if positive and value < 0:
        raise IngestError(f"{name} is not negative")
    return float(value)


def claim(doc: Any) -> dict[str, Any]:
    """The validated rule claim of *doc* (fails on any unknown or missing field)."""
    if not isinstance(doc, dict) or doc.get("convention") != CONVENTION or set(doc) != set(_KEYS):
        raise IngestError(f"not an {CONVENTION} claim")
    if not isinstance(doc["name"], str) or not NAME.fullmatch(doc["name"]):
        raise IngestError("a rule name matches [a-z0-9][a-z0-9._-]{0,63}")
    if not isinstance(doc["scorer"], str) or not SCORER.fullmatch(doc["scorer"]):
        raise IngestError("the scorer is python:MODULE:FUNC or python:FILE.py:FUNC")
    if doc["closure"] is not None and not (isinstance(doc["closure"], str)
                                           and PIN.fullmatch(doc["closure"])):  # fmt: skip
        raise IngestError("closure is a scorer closure digest (sha256:...) or null")
    seq = doc["from_seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise IngestError("from_seq is a batch sequence number")
    if not isinstance(doc["policy"], str) or not isinstance(doc["policy_digest"], str):
        raise IngestError("a rule names its sampling policy and the policy's digest")
    if not isinstance(doc["issued_at"], str) or not _ingest_policy.ISSUED.fullmatch(
        doc["issued_at"]
    ):
        raise IngestError("issued_at is a UTC time YYYY-MM-DDTHH:MM:SSZ")
    return {**{k: doc[k] for k in _KEYS}, "stream": _ingest_policy.stream_name(doc["stream"]),
            "floor": _number("floor", doc["floor"]),
            "max_drop": _number("max_drop", doc["max_drop"], positive=True)}  # fmt: skip


def digest(rule: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(claim(rule))).hexdigest()


def unit_of(index: int, event: Any) -> str:
    run = event.get("run") if isinstance(event, dict) else None
    if isinstance(run, str) and 0 < len(run) <= MAX_UNIT:
        return run
    return f"event:{index}"


def units(batch: dict[str, Any]) -> dict[str, list[tuple[int, Any]]]:
    """``{unit: [(index, event), ...]}`` of a batch claim's captured events (sorted)."""
    from opentine._ingest_verify import _lines

    rows = _lines(batch.get("events"))
    if rows is None:
        raise IngestError("the batch's captured events cannot be read")
    out: dict[str, list[tuple[int, Any]]] = {}
    for row in rows:
        index = row.get("i")
        if isinstance(index, bool) or not isinstance(index, int):
            raise IngestError("a captured event has no index")
        out.setdefault(unit_of(index, row.get("e")), []).append((index, row.get("e")))
    return {u: sorted(out[u], key=lambda r: r[0]) for u in sorted(out)}


def unit_digest(found: dict[str, list[tuple[int, Any]]]) -> str:
    """What a verdict must cover: every unit with its indices, as a digest."""
    shape = [[u, [i for i, _ in rows]] for u, rows in sorted(found.items())]
    return "sha256:" + hashlib.sha256(canonical_json(shape)).hexdigest()


def build(repo: Any, name: str, stream: str, scorer: str, *, issued_at: str,
          closure: str | None = None, floor: float | None = None,
          max_drop: float | None = None, from_start: bool = False) -> dict[str, Any]:  # fmt: skip
    """A rule claim bound to the stream's current signed sampling policy."""
    from opentine._ingest_batch import CONVENTION as BATCH
    from opentine._ingest_batch import current_policy

    policy = current_policy(repo, stream)
    head = _ingest_holds.head(repo, stream)
    last = _ingest_holds.read(repo, head, BATCH) if head else None
    start = 0 if from_start or last is None else int(last["claim"]["seq"]) + 1
    return claim({"convention": CONVENTION, "name": name, "stream": stream, "scorer": scorer,
                  "closure": closure, "policy": policy["id"],
                  "policy_digest": _ingest_policy.digest(policy["claim"]), "from_seq": start,
                  "floor": floor, "max_drop": max_drop, "issued_at": issued_at})  # fmt: skip


def judge(signer: str | None, roles: dict[str, Any]) -> str | None:
    """``None`` when a rule signed by *signer* counts (the sampling-policy keys)."""
    code = _ingest_policy.judge(signer, roles)
    return None if code is None else code.replace("ingest.policy", "ingest.rule", 1)


def record(repo: Any, rule: dict[str, Any], key: Any) -> str:
    """Sign and hold *rule*; refuses a key that could not make it count."""
    from opentine._key_roles_pin import resolve
    from opentine._signing_pins import key_fingerprint

    clean = claim(rule)
    signer = key_fingerprint(key.public_key().public_bytes_raw())
    code = judge(signer, resolve(repo.path))
    if code is not None:
        raise IngestError(f"{code}: a rule is signed by a pinned policy key, never an optimizer")
    target = _ingest_policy.anchor(repo, clean["stream"])
    oid = _ingest_holds.write(repo, target, clean, key, previous=None, signed_at=clean["issued_at"])
    _ingest_holds.hold(repo, f"{HOLD_RULE}{clean['stream']}:{clean['name']}", oid)
    return oid


def read(repo: Any, oid: str) -> dict[str, Any]:
    """One rule row, its claim validated; raises when it is not a readable rule."""
    row = _ingest_holds.read(repo, oid, CONVENTION)
    if row is None:
        raise IngestError(f"{oid} is not an ingest rule")
    return {**row, "claim": claim(row["claim"])}


def rules(repo: Any, stream: str | None = None) -> list[str]:
    """The held rule ids (of one stream), sorted."""
    from opentine.repository._holds import holds_path, read_holds

    prefix = HOLD_RULE + (f"{stream}:" if stream else "")
    return sorted({r["oid"] for r in read_holds(holds_path(repo))
                   if r["target"].startswith(prefix)})  # fmt: skip


def stored(repo: Any) -> list[str]:
    """Every rule id in the object store, held or not (a dropped hold hides none)."""
    from opentine.repository._objects import iter_typed_object_oids

    return sorted(oid for oid in iter_typed_object_oids(repo.path, {"annotation"}, limit=10**7)
                  if _ingest_holds.read(repo, oid, CONVENTION) is not None)  # fmt: skip


def verdicts(repo: Any, rule: str) -> list[dict[str, Any]]:
    """Every verdict of *rule* in the object store, held or not, by ``(batch_seq, id)``.

    Read from the store rather than the holds file, so a dropped hold row hides
    neither a verdict nor a second verdict for the same batch.
    """
    from opentine.repository._objects import iter_typed_object_oids

    out = []
    for oid in iter_typed_object_oids(repo.path, {"annotation"}, limit=10**7):
        row = _ingest_holds.read(repo, oid, VERDICT)
        if row is not None and row["claim"].get("rule") == rule:
            out.append(row)
    return sorted(out, key=lambda r: (_seq(r["claim"].get("batch_seq")), r["id"]))


def _seq(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else -1


__all__ = ["CONVENTION", "HOLD_RULE", "HOLD_VERDICT", "VERDICT", "build", "claim", "digest",
           "judge", "read", "record", "rules", "stored", "unit_digest", "unit_of", "units",
           "verdicts"]  # fmt: skip
