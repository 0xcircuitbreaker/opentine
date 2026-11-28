"""Run and verify an ingest scoring rule (0.94): ``tine ingest rule run|verify``.

:func:`run` scores, in order, every batch of the rule's stream from the rule's
``from_seq`` that has no verdict yet. A batch sampled under a policy other than
the one the rule pins refuses (``ingest.rule-policy``): the rule stops rather
than score a sample it was not bound to. Each batch gives one signed verdict::

    {"convention": "opentine.ingest-rule-verdict/1", "rule": RULE-ID,
     "rule_digest": "sha256:...", "stream": S, "batch": BATCH-ID, "batch_seq": N,
     "policy_digest": "sha256:...", "units_digest": "sha256:...",
     "scorer": {"version": PIN, "closure": "sha256:..."},
     "runs": [{"run": UNIT, "indices": [I, ...], "score": NUMBER | null}],
     "mean": NUMBER | null, "previous": VERDICT-ID | null, "at": TIME}

:func:`verify` recomputes the unit set of every batch from the signed batch
and checks each verdict against it. ``fail`` codes (command level):
``ingest.rule-role`` (and ``-unsigned``/``-unpinned``/``-optimizer-key``), a
rule that cannot count; ``ingest.rule-verdict-role``, a verdict not signed by
a pinned runner key; ``ingest.rule-steered``, a verdict whose units are not
exactly the batch's; ``ingest.rule-batch``, a verdict that names another
batch, sequence or policy; ``ingest.rule-duplicate``, two verdicts for one
batch; ``ingest.rule-gap``, an unscored batch before a scored one;
``ingest.rule-closure``, a scorer closure other than the pinned one, or a
closure that changes between verdicts. ``ingest.rule-pending`` (batches after
the last verdict) is advisory.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

from opentine import _ingest_batch, _ingest_holds, _ingest_rule, _key_roles_pin
from opentine._ingest_policy import IngestError
from opentine._monitor_ledger import walk


def _batches(repo: Any, stream: str) -> list[dict[str, Any]]:
    rows, problems = walk(repo, _ingest_holds.head(repo, stream), _ingest_batch.CONVENTION)
    if problems:
        raise IngestError(f"stream {stream} does not verify: {problems[0]}")
    return rows


def _default_scorer(rule: dict[str, Any]) -> Any:
    from opentine._scorer_isolated import isolated

    return isolated(rule["scorer"], expect=rule["closure"])


def _mean(rows: list[dict[str, Any]]) -> float | None:
    found = [r["score"] for r in rows if r["score"] is not None]
    return sum(found) / len(found) if found else None


def run(repo: Any, rule_id: str, key: Any, *, at: str,
        scorer_for: Callable[[dict[str, Any]], Any] = _default_scorer,
        ) -> list[dict[str, Any]]:  # fmt: skip
    """Score every pending batch of the rule; one summary row per verdict written."""
    from opentine._signing_pins import key_fingerprint

    rule_row = _ingest_rule.read(repo, rule_id)
    rule = rule_row["claim"]
    roles = _key_roles_pin.resolve(repo.path)
    code = _ingest_rule.judge(rule_row["signer"], roles)
    if code is not None:
        raise IngestError(f"{code}: {rule_id} does not count, so it is not run")
    signer = key_fingerprint(key.public_key().public_bytes_raw())
    writer = _writer(signer, roles)
    if writer is not None:
        raise IngestError(f"{writer}: verdicts are signed by a pinned runner key")
    done = _ingest_rule.verdicts(repo, rule_id)
    scored = {v["claim"].get("batch_seq") for v in done}
    previous = done[-1]["id"] if done else None
    scorer = scorer_for(rule)
    out = []
    for batch in _batches(repo, rule["stream"]):
        seq = batch["claim"]["seq"]
        if seq < rule["from_seq"] or seq in scored:
            continue
        if batch["claim"].get("policy_digest") != rule["policy_digest"]:
            raise IngestError(f"ingest.rule-policy: batch {seq} was sampled under another "
                              "policy than the rule pins; sign a new rule")  # fmt: skip
        found = _ingest_rule.units(batch["claim"])
        pairs = [({"id": u, "run": u, "stream": rule["stream"], "indices": [i for i, _ in rows]},
                  [e for _, e in rows]) for u, rows in found.items()]  # fmt: skip
        scores = scorer.batch(pairs) if pairs else []
        runs = [{"run": item["id"], "indices": item["indices"],
                 "score": s if s is None or math.isfinite(s) else None}
                for (item, _), s in zip(pairs, scores, strict=True)]  # fmt: skip
        verdict = {"convention": _ingest_rule.VERDICT, "rule": rule_id,
                   "rule_digest": _ingest_rule.digest(rule), "stream": rule["stream"],
                   "batch": batch["id"], "batch_seq": seq,
                   "policy_digest": batch["claim"]["policy_digest"],
                   "units_digest": _ingest_rule.unit_digest(found),
                   "scorer": {"version": str(scorer.version),
                              "closure": _closure(scorer)},
                   "runs": runs, "mean": _mean(runs), "previous": previous, "at": at}  # fmt: skip
        oid = _ingest_holds.write(repo, batch["target"], verdict, key, previous=previous,
                                  signed_at=at)  # fmt: skip
        _ingest_holds.hold(repo, f"{_ingest_rule.HOLD_VERDICT}{rule_id}:{seq}", oid)
        previous = oid
        out.append({"id": oid, "batch": batch["id"], "batch_seq": seq, "units": len(runs),
                    "mean": verdict["mean"]})  # fmt: skip
    return out


def _closure(scorer: Any) -> str | None:
    from opentine._scorer_closure import closure_digest

    config = getattr(scorer, "config", None)
    doc = config.get("closure") if isinstance(config, dict) else None
    return closure_digest(doc) if isinstance(doc, dict) else None


def _writer(signer: str, roles: dict[str, Any]) -> str | None:
    from opentine._ingest_policy import judge_writer

    code = judge_writer(signer, roles)
    return None if code is None else code.replace("ingest.batch", "ingest.rule-verdict", 1)


def _f(level: str, code: str, where: str | None, message: str) -> dict[str, Any]:
    return {"level": level, "code": code, "verdict": where, "message": message}


def _check(row: dict[str, Any], batch: dict[str, Any] | None, rule_id: str,
           rule: dict[str, Any], roles: dict[str, Any]) -> list[dict[str, Any]]:  # fmt: skip
    claim, oid, out = row["claim"], row["id"], []
    code = _writer(row["signer"], roles) if row["signed"] else "unsigned"
    if code is not None:
        out.append(_f("fail", "ingest.rule-verdict-role", oid, f"the verdict signer: {code}"))
    if (
        batch is None
        or claim.get("batch") != batch["id"]
        or claim.get("policy_digest") != batch["claim"].get("policy_digest")
        or claim.get("rule_digest") != _ingest_rule.digest(rule)
    ):
        out.append(_f("fail", "ingest.rule-batch", oid,
                      "the verdict names another batch, policy or rule"))  # fmt: skip
        return out
    found = _ingest_rule.units(batch["claim"])
    runs = claim.get("runs") if isinstance(claim.get("runs"), list) else []
    shown = {r.get("run"): r.get("indices") for r in runs if isinstance(r, dict)}
    wanted = {u: [i for i, _ in rows] for u, rows in found.items()}
    if (shown != wanted or len(runs) != len(wanted)
            or claim.get("units_digest") != _ingest_rule.unit_digest(found)):  # fmt: skip
        missing = sorted(set(wanted) - set(shown))
        out.append(_f("fail", "ingest.rule-steered", oid,
                      f"the verdict does not score exactly the sampled units "
                      f"({len(missing)} left out)"))  # fmt: skip
    closure = (claim.get("scorer") or {}).get("closure")
    if rule["closure"] is not None and closure != rule["closure"]:
        out.append(_f("fail", "ingest.rule-closure", oid,
                      f"closure {closure}, the rule pins {rule['closure']}"))  # fmt: skip
    return out


def _point(seq: Any, group: list[dict[str, Any]]) -> dict[str, Any]:
    """A batch's point: with two verdicts, the lower mean (a rerun never hides a drop)."""
    means = [r for r in group if isinstance(r["claim"].get("mean"), (int, float))]
    row = min(means, key=lambda r: r["claim"]["mean"]) if means else group[0]
    runs = [r for r in row["claim"].get("runs") or [] if isinstance(r, dict)]
    unscored = sum(1 for r in runs if not isinstance(r.get("score"), int | float))
    return {"verdict": row["id"], "batch_seq": seq, "mean": row["claim"].get("mean"),
            "units": len(runs), "unscored": unscored}  # fmt: skip


def _order(pair: tuple[Any, Any]) -> int:
    return _ingest_rule._seq(pair[0])


def verify(repo: Any, rule_id: str) -> dict[str, Any]:
    """The rule's report: counts, findings and per-verdict means, in batch order."""
    rule_row = _ingest_rule.read(repo, rule_id)
    rule = rule_row["claim"]
    roles = _key_roles_pin.resolve(repo.path)
    findings = []
    code = _ingest_rule.judge(rule_row["signer"], roles)
    if code is not None:
        findings.append(_f("fail", code, None, "the rule does not count"))
    batches = {b["claim"]["seq"]: b for b in _batches(repo, rule["stream"])}
    rows = _ingest_rule.verdicts(repo, rule_id)
    by_seq: dict[Any, list[dict[str, Any]]] = {}
    for row in rows:
        by_seq.setdefault(row["claim"].get("batch_seq"), []).append(row)
    for seq, group in sorted(by_seq.items(), key=_order):
        if len(group) > 1:
            findings.append(_f("fail", "ingest.rule-duplicate", group[1]["id"],
                               f"batch {seq} has {len(group)} verdicts"))  # fmt: skip
        for row in group:
            findings += _check(row, batches.get(seq), rule_id, rule, roles)
    closures = {(r["claim"].get("scorer") or {}).get("closure") for r in rows}
    if len(closures) > 1:
        findings.append(_f("fail", "ingest.rule-closure", None,
                           "the scorer closure changed between verdicts"))  # fmt: skip
    wanted = [s for s in sorted(batches) if s >= rule["from_seq"]]
    last = max((s for s in by_seq if s in batches), default=None)
    gaps = [s for s in wanted if s not in by_seq and last is not None and s < last]
    pending = [s for s in wanted if s not in by_seq and (last is None or s > last)]
    for seq in gaps:
        findings.append(_f("fail", "ingest.rule-gap", None, f"batch {seq} was never scored"))
    if pending:
        findings.append(_f("advisory", "ingest.rule-pending", None,
                           f"{len(pending)} batch(es) not scored yet"))  # fmt: skip
    series = [_point(s, g) for s, g in sorted(by_seq.items(), key=_order)]
    return {"rule": rule_id, "name": rule["name"], "stream": rule["stream"],
            "roles": roles.get("status"), "batches": len(wanted), "scored": len(by_seq),
            "pending": len(pending), "series": series,
            "ok": not any(f["level"] == "fail" for f in findings),
            "findings": findings}  # fmt: skip


__all__ = ["run", "verify"]
