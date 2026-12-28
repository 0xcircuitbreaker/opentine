"""Harness-sensitivity A/B records (0.97): the ``opentine.harness-ab/1`` file convention.

``tine study experiment ab --harness OLD NEW --eval EVAL --key-file KEY`` runs two builds of
a harness over the same eval and the eval's committed seeds, then signs::

    {"convention": "opentine.harness-ab/1", "eval": {"path", "digest"},
     "seeds": [INT], "old": {"spec", "digest"}, "new": {"spec", "digest"},
     "rows": [{"seed", "old", "new", "delta"}], "delta": DEC,
     "interval": {"low": DEC, "high": DEC}, "created_at": TIME, "signer": "sha256:..",
     "signature": {tine-sig/3 block}}

A harness is ``FILE.py:FUNC``; ``FUNC(eval_document, seed)`` returns a score in
0..1, and the harness digest is ``sha256:`` of FILE's bytes. The seeds are the
eval document's ``seeds`` list (three seeds ``0, 1, 2`` when it names none):
the caller cannot choose them, so a favourable seed cannot be picked. Scores
and deltas are decimal strings (``new - old``, 6 places); ``delta`` is the mean
per-seed delta and ``interval`` the lowest and highest per-seed delta.

Only a key in an owner-pinned ``scorer``, ``eval`` or ``verdict`` role may sign,
never an ``optimizer`` key (:mod:`opentine._experiment_check`). No object kind
and no ``tine verify`` code is added (docs/EXPERIMENTS.md).
"""

from __future__ import annotations

import hashlib
from decimal import ROUND_HALF_EVEN, Decimal
from pathlib import Path
from typing import Any

from opentine import _experiment as exp
from opentine import _signed_doc
from opentine._utc import now

CONVENTION = "opentine.harness-ab/1"
DOMAIN = b"opentine.harness-ab.v1:"
FIELDS = ("convention", "eval", "seeds", "old", "new", "rows", "delta", "interval",
          "created_at", "signer")  # fmt: skip
DEFAULT_SEEDS = (0, 1, 2)
MAX_SEEDS = 1000
_PLACES = Decimal("0.000001")


def dec(value: Any) -> str:
    """*value* as a 6-place decimal string (``-0`` normalised to ``0.000000``)."""
    number = Decimal(str(value)).quantize(_PLACES, rounding=ROUND_HALF_EVEN)
    return str(number + 0)


def score(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        raise ValueError(f"a harness returned {value!r}, not a score")
    try:
        number = Decimal(str(value))
    except ArithmeticError as exc:
        raise ValueError(f"a harness returned {value!r}, not a score") from exc
    if not number.is_finite() or not 0 <= number <= 1:
        raise ValueError(f"a harness returned {value!r}, not a score in 0..1")
    return dec(number)


def file_digest(path: str | Path) -> str:
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def harness_file(spec: str) -> Path:
    where, sep, name = spec.rpartition(":")
    if not sep or not where.endswith(".py") or not name.isidentifier():
        raise ValueError(f"harness {spec!r}: use FILE.py:FUNC")
    return Path(where)


def load_eval(path: str | Path) -> tuple[Any, str, list[int]]:
    """``(document, digest, committed seeds)`` for the eval at *path*."""
    from opentine._json_shallow import loads

    raw = Path(path).read_bytes()
    doc = loads(raw)
    named = doc.get("seeds") if isinstance(doc, dict) else None
    seeds = list(DEFAULT_SEEDS) if named is None else named
    if not isinstance(seeds, list) or not 1 <= len(seeds) <= MAX_SEEDS or not all(
        isinstance(s, int) and not isinstance(s, bool) for s in seeds
    ) or len(set(seeds)) != len(seeds):  # fmt: skip
        raise ValueError(f"{path}: seeds is a list of 1..{MAX_SEEDS} distinct integers")
    return doc, "sha256:" + hashlib.sha256(raw).hexdigest(), seeds


def summarise(rows: list[dict[str, Any]]) -> tuple[str, dict[str, str]]:
    """The mean delta and ``{low, high}`` of *rows* (each ``{"delta": DEC}``)."""
    deltas = [Decimal(r["delta"]) for r in rows]
    if not deltas:
        raise ValueError("no seeds were run")
    mean = sum(deltas, Decimal(0)) / len(deltas)
    return dec(mean), {"low": dec(min(deltas)), "high": dec(max(deltas))}


def run(old: str, new: str, eval_path: str | Path) -> dict[str, Any]:
    """The unsigned record: both harnesses over every committed seed, in seed order."""
    from opentine._reproduce import load_runner

    doc, digest, seeds = load_eval(eval_path)
    sides = {}
    for name, spec in (("old", old), ("new", new)):
        path = harness_file(spec)
        sides[name] = (spec, file_digest(path), load_runner(spec, Path(".")))
    rows = []
    for seed in seeds:
        got = {name: score(func(doc, seed)) for name, (_s, _d, func) in sides.items()}
        delta = dec(Decimal(got["new"]) - Decimal(got["old"]))
        rows.append({"seed": seed, "old": got["old"], "new": got["new"], "delta": delta})
    mean, interval = summarise(rows)
    return {"convention": CONVENTION,
            "eval": {"path": Path(eval_path).as_posix(), "digest": digest}, "seeds": seeds,
            **{n: {"spec": s, "digest": d} for n, (s, d, _f) in sides.items()},
            "rows": rows, "delta": mean, "interval": interval}  # fmt: skip


def sign(doc: dict[str, Any], private_key: Any, *, at: str | None = None) -> dict[str, Any]:
    from opentine._signing_keys import load_ed25519_private
    from opentine._signing_pins import key_fingerprint

    private = load_ed25519_private(private_key)
    out = {k: v for k, v in doc.items() if k != "signature"}
    out["created_at"] = at or now()
    if not exp.TIME_RE.fullmatch(out["created_at"]):
        raise ValueError("--at is YYYY-MM-DDTHH:MM:SSZ")
    out["signer"] = key_fingerprint(private.public_key().public_bytes_raw())
    body = {n: out.get(n) for n in FIELDS}
    out["signature"] = _signed_doc.sign(DOMAIN, body, private, signer=out["signer"],
                                        signed_at=out["created_at"])  # fmt: skip
    return out


def verify(doc: dict[str, Any]) -> str | None:
    return exp.verify(doc, DOMAIN, FIELDS)


__all__ = ["CONVENTION", "DEFAULT_SEEDS", "DOMAIN", "FIELDS", "dec", "file_digest",
           "harness_file", "load_eval", "run", "score", "sign", "summarise", "verify"]  # fmt: skip
