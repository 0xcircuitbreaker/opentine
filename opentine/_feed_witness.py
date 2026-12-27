"""``tine trust witness feed SNAPSHOT``: witness a verified-results feed (0.99).

Two tiers, both built on the checkpoint witness (:mod:`opentine._witness`),
which refuses a rollback or fork against the last checkpoint this witness
cosigned for the origin:

* ``attested``: the snapshot must be self-consistent (signed checkpoint,
  entries matching its root, nothing truncated) and extend what this witness
  saw; the cosignature says only that;
* ``recomputed`` (the default): additionally every entry's object must hash to
  its id and its verdict must verify and be trusted under *this witness's*
  own trust list (:mod:`opentine._feed_trust`). One untrusted, forged or
  pending verdict and the witness cosigns nothing (fail closed).

The cosignature line does not carry the tier, so a subscriber decides which
witnesses it trusts for which tier through its own trust list; the tier is in
the command's output for the publisher's records.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine import _feed_check, _feed_trust, _witness
from opentine._feed import FeedError
from opentine.repository import _tlog

TIERS = ("recomputed", "attested")


def recheck(store: Path | None, opened: dict[str, Any]) -> list[dict[str, Any]]:
    """Every entry that does not verify as a trusted verdict here, with its code."""
    keys, why = _feed_trust.verdict_keys(store)
    problems = []
    for oid in opened["entries"]:
        try:
            payload = _feed_check.entry_payload(opened, oid)
        except FeedError as exc:
            problems.append({"verdict": oid, "code": exc.code, "detail": str(exc)})
            continue
        status, code, detail = _feed_trust.check_verdict(payload, keys, why)
        if status != "trusted":
            problems.append({"verdict": oid, "code": code, "detail": detail})
    return problems


def witness_feed(raw: bytes, private: Any, name: str, state: Path, *, store: Path | None,
                 tier: str = "recomputed", log_vkey: str | None = None,
                 timestamp: int | None = None) -> dict[str, Any]:  # fmt: skip
    """The cosigned checkpoint, or FeedError naming why this witness refused."""
    if tier not in TIERS:
        raise FeedError("witness.tier", f"tier is one of {', '.join(TIERS)}")
    data = _feed_check.parse(raw)
    vkey = log_vkey or data["vkey"]
    opened = _feed_check.open_snapshot(data, vkey)
    if tier == "recomputed":
        problems = recheck(store, opened)
        if problems:
            first = problems[0]
            raise FeedError("witness.refused", f"{len(problems)} entries do not verify here: "
                            f"{first['verdict']} {first['code']}: {first['detail']}")  # fmt: skip
    try:
        result = _witness.witness(opened["note"], vkey, private, name, state,
                                  hashes=_feed_check.hashes(opened["raw"]),
                                  timestamp=timestamp)  # fmt: skip
    except _tlog.LogError as exc:
        text = str(exc)
        code = "feed.rollback" if text.startswith("rollback") else "feed.fork"
        raise FeedError(code, text) from exc
    return {"command": "witness feed", "schema": "tine-cli-feed-ops/1", "ok": True,
            "tier": tier, "origin": result["origin"], "size": result["size"],
            "previous_size": result["previous_size"], "witness": name,
            "checkpoint": result["checkpoint"]}  # fmt: skip


__all__ = ["TIERS", "recheck", "witness_feed"]
