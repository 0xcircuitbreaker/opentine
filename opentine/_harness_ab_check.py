"""``tine study experiment check`` for an ``opentine.harness-ab/1`` record (0.97).

Codes are ``tine study experiment check`` codes, not ``tine verify`` codes. Every one
is a ``fail`` (the check is a gate and fails closed):

* ``experiment.malformed`` / ``experiment.unsigned`` / ``experiment.bad-signature``;
* ``experiment.key-separation`` - the signer holds the pinned ``optimizer`` role;
* ``experiment.ab-signer-unpinned`` - the signer is not a pinned
  ``scorer``/``eval``/``verdict`` key, or no owner-signed trust bundle is pinned;
* ``experiment.ab-eval-missing`` / ``experiment.ab-eval-mismatch`` - no ``--eval``
  was given, or its digest is not the recorded one;
* ``experiment.ab-seeds`` - a committed seed has no row, a row is for a seed the
  eval does not commit, or a seed appears twice (a cherry-picked seed set);
* ``experiment.ab-harness-missing`` / ``experiment.ab-harness-mismatch`` - no
  ``--harness OLD NEW`` was given, or a file's digest or function name is not the
  recorded one;
* ``experiment.ab-delta-mismatch`` - a row's delta, or the mean or interval, is
  not what the per-seed scores give.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

from opentine import _harness_ab as ab
from opentine._experiment import DIGEST_RE, TIME_RE
from opentine._experiment_check import VERDICT_ROLES

_DEC = re.compile(r"-?[0-9]+\.[0-9]{6}")
_SIDE = ("spec", "digest")


def _finding(code: str, message: str, row: str | None = None) -> dict[str, Any]:
    return {"level": "fail", "code": f"fail:experiment.{code}", "row": row, "message": message}


def problems(doc: Any) -> list[str]:
    if not isinstance(doc, dict) or doc.get("convention") != ab.CONVENTION:
        return ["not an opentine.harness-ab/1 document"]
    if set(doc) - {*ab.FIELDS, "signature"} or set(ab.FIELDS) - set(doc):
        return [f"the record has exactly the fields {', '.join(ab.FIELDS)} and signature"]
    ev = doc["eval"]
    if not isinstance(ev, dict) or set(ev) != {"path", "digest"} or not isinstance(
        ev["digest"], str) or not DIGEST_RE.fullmatch(ev["digest"]):  # fmt: skip
        return ["eval is {path, digest: sha256:..}"]
    for side in ("old", "new"):
        got = doc[side]
        if not isinstance(got, dict) or set(got) != set(_SIDE) or not isinstance(
            got["digest"], str) or not DIGEST_RE.fullmatch(got["digest"]):  # fmt: skip
            return [f"{side} is {{spec, digest: sha256:..}}"]
    if not isinstance(doc["seeds"], list) or not all(
        isinstance(s, int) and not isinstance(s, bool) for s in doc["seeds"]
    ):
        return ["seeds is a list of integers"]
    rows = doc["rows"]
    if not isinstance(rows, list) or not all(
        isinstance(r, dict) and set(r) == {"seed", "old", "new", "delta"}
        and isinstance(r["seed"], int) and not isinstance(r["seed"], bool)
        and all(isinstance(r[k], str) and _DEC.fullmatch(r[k]) for k in ("old", "new", "delta"))
        for r in rows
    ):  # fmt: skip
        return ["rows are {seed, old, new, delta} with 6-place decimal strings"]
    interval = doc["interval"]
    if not isinstance(doc["delta"], str) or not isinstance(interval, dict) \
            or set(interval) != {"low", "high"}:  # fmt: skip
        return ["delta is a decimal string and interval is {low, high}"]
    if not isinstance(doc["created_at"], str) or not TIME_RE.fullmatch(doc["created_at"]):
        return ["created_at is YYYY-MM-DDTHH:MM:SSZ"]
    return []


def _signer(doc: dict[str, Any], pinned: dict[str, Any]) -> list[dict[str, Any]]:
    signer, keys = doc.get("signer"), pinned["roles"]
    if signer in keys.get("optimizer", []):
        return [_finding("key-separation", f"signer {signer} holds the optimizer role")]
    if pinned["status"] != "pinned":
        return [_finding("ab-signer-unpinned", "no owner-signed trust bundle pins the roles")]
    if not any(signer in keys.get(r, []) for r in VERDICT_ROLES):
        return [_finding("ab-signer-unpinned", f"{signer} is not a pinned scorer/eval/verdict key")]
    return []


def _seeds(doc: dict[str, Any], committed: list[int]) -> list[dict[str, Any]]:
    ran = [r["seed"] for r in doc["rows"]]
    out = []
    if len(set(ran)) != len(ran):
        out.append(_finding("ab-seeds", "a seed has more than one row"))
    if doc["seeds"] != committed:
        out.append(_finding("ab-seeds", f"the record names seeds {doc['seeds']}, "
                                        f"the eval commits {committed}"))  # fmt: skip
    for seed in sorted(set(committed) - set(ran)):
        out.append(_finding("ab-seeds", f"committed seed {seed} has no row", str(seed)))
    for seed in sorted(set(ran) - set(committed)):
        out.append(_finding("ab-seeds", f"seed {seed} is not committed by the eval", str(seed)))
    return out


def _deltas(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for r in doc["rows"]:
        want = ab.dec(Decimal(r["new"]) - Decimal(r["old"]))
        if want != r["delta"]:
            out.append(_finding("ab-delta-mismatch", f"delta is {r['delta']}, the scores give "
                                f"{want}", str(r["seed"])))  # fmt: skip
    if doc["rows"]:
        mean, interval = ab.summarise(
            [{"delta": ab.dec(Decimal(r["new"]) - Decimal(r["old"]))} for r in doc["rows"]]
        )
        if mean != doc["delta"] or interval != doc["interval"]:
            out.append(_finding("ab-delta-mismatch", f"the scores give delta {mean} in "
                                f"[{interval['low']}, {interval['high']}]"))  # fmt: skip
    return out


def check(doc: Any, *, eval_path: Any, harness: list[str] | None,
          pinned: dict[str, Any]) -> list[dict[str, Any]]:  # fmt: skip
    """Every finding for the record *doc* against the eval and harness files given."""
    bad = problems(doc)
    if bad:
        return [_finding("malformed", bad[0])]
    why = ab.verify(doc)
    found = [_finding("unsigned" if why == "unsigned" else "bad-signature", why)] if why else []
    found += _signer(doc, pinned)
    if eval_path is None:
        found.append(_finding("ab-eval-missing", "name the eval the record is about (--eval)"))
    else:
        _doc, digest, committed = ab.load_eval(eval_path)
        if digest != doc["eval"]["digest"]:
            found.append(_finding("ab-eval-mismatch", f"the eval is {digest}, the record names "
                                  f"{doc['eval']['digest']}"))  # fmt: skip
        found += _seeds(doc, committed)
    if not harness:
        found.append(_finding("ab-harness-missing", "name both harness files (--harness OLD NEW)"))
    else:
        for side, spec in zip(("old", "new"), harness, strict=True):
            got = ab.file_digest(ab.harness_file(spec))
            func, named = spec.rpartition(":")[2], str(doc[side]["spec"]).rpartition(":")[2]
            if func != named:
                found.append(_finding("ab-harness-mismatch", f"{side} harness runs {func}, the "
                                      f"record ran {named}"))  # fmt: skip
            if got != doc[side]["digest"]:
                found.append(_finding("ab-harness-mismatch", f"{side} harness is {got}, the "
                                      f"record names {doc[side]['digest']}"))  # fmt: skip
    return found + _deltas(doc)


__all__ = ["check", "problems"]
