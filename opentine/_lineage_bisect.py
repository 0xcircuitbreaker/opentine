"""``tine lineage bisect GOOD BAD``: the first variant where a metric regressed (0.92).

The walk runs over the lineage folder alone. It finds the parent path from
GOOD down to BAD (the shortest, ties broken by parent order), scores every
variant on it from its own recorded evals (``pass_rate``: the share of passed
verdicts; ``score``: the mean score; a verdict whose score is
not a finite number leaves the variant unscored), and names the first variant whose value is
below GOOD's by more than ``tolerance``. A variant regressed when
``value < baseline - tolerance``.

It fails closed: every variant on the path must pass ``tine lineage check``
(signed record, present and verifying evals, trusted signers when pinned), and
every one must carry verdicts for its mutation run. Otherwise the result is not
``ok`` and names each gap, rather than guessing past a missing record.
Command-level codes:

``lineage-bisect.not-ancestor``  GOOD is not an ancestor of BAD (or either has no record);
``lineage-bisect.gap``           a variant on the path fails the lineage check;
``lineage-bisect.no-metric``     a variant on the path has no verdicts to score.
"""

from __future__ import annotations

from collections import deque
from decimal import Decimal, InvalidOperation
from typing import Any

METRICS = ("pass_rate", "score")


def _claim(files: dict[str, bytes], variant: str) -> dict[str, Any] | None:
    from opentine._lineage import loads

    raw = files.get(f"variants/{variant[7:]}.json")
    try:
        claim = loads(raw).get("claim") if raw is not None else None
    except (ValueError, RecursionError, UnicodeDecodeError, AttributeError):
        return None
    return claim if isinstance(claim, dict) else None


def path(files: dict[str, bytes], good: str, bad: str) -> list[str] | None:
    """Variants from GOOD to BAD along parent links, or ``None``."""
    seen, queue = {bad: None}, deque([bad])
    while queue:
        here = queue.popleft()
        if here == good:
            out = [here]
            while seen[out[-1]] is not None:
                out.append(seen[out[-1]])
            return out
        claim = _claim(files, here)
        parents = claim.get("parents") if claim else None
        for parent in parents if isinstance(parents, list) else []:
            if isinstance(parent, str) and parent not in seen:
                seen[parent] = here
                queue.append(parent)
    return None


def _score(row: dict[str, Any], metric: str) -> Decimal | None:
    if metric == "pass_rate":
        return Decimal(1 if row.get("passed") is True else 0)
    raw = row.get("score")
    if type(raw) not in (int, float):
        return None
    try:
        found = Decimal(str(raw))
    except InvalidOperation:
        return None
    return found if found.is_finite() else None


def value(files: dict[str, bytes], claim: dict[str, Any], metric: str) -> Decimal | None:
    """The metric over the variant's recorded verdicts of its mutation run."""
    from opentine._lineage import loads

    total, n = Decimal(0), 0
    for entry in claim.get("evals") if isinstance(claim.get("evals"), list) else []:
        ident = entry.get("eval") if isinstance(entry, dict) else None
        raw = files.get(f"evals/{ident[7:]}.jsonl") if isinstance(ident, str) else None
        for line in (raw or b"").decode("utf-8", "replace").split("\n"):
            try:
                row = loads(line) if line.strip() else None
            except (ValueError, RecursionError):
                row = None
            if not isinstance(row, dict) or row.get("run") != claim.get("mutation_run"):
                continue
            found = _score(row, metric)
            if found is None:
                return None  # an unscorable verdict fails closed rather than being skipped
            total += found
            n += 1
    return total / n if n else None


def _finding(code: str, variant: str, detail: str) -> dict[str, str]:
    return {"code": f"lineage-bisect.{code}", "variant": variant, "detail": detail}


def bisect(files: dict[str, bytes], good: str, bad: str, *, metric: str = "pass_rate",
           tolerance: str = "0", trust: Any = None) -> dict[str, Any]:  # fmt: skip
    from opentine._lineage_check import check

    if metric not in METRICS:
        raise ValueError(f"--metric is one of {', '.join(METRICS)}")
    try:
        slack = Decimal(tolerance)
    except InvalidOperation as exc:
        raise ValueError("--tolerance is a decimal") from exc
    if not slack.is_finite() or slack < 0:
        raise ValueError("--tolerance is a non-negative decimal")
    row: dict[str, Any] = {"ok": False, "good": good, "bad": bad, "metric": metric,
                           "tolerance": str(slack), "baseline": None, "path": [],
                           "first_regressed": None, "findings": []}  # fmt: skip
    walk = path(files, good, bad)
    if walk is None:
        row["findings"].append(_finding("not-ancestor", good, f"{good} is not an ancestor "
                                        f"of {bad} in the lineage folder"))  # fmt: skip
        return row
    on_path = set(walk)
    for item in check(files, bad, trust)["findings"]:
        if item["variant"] in on_path:
            row["findings"].append(_finding("gap", item["variant"],
                                            f"{item['code']}: {item['detail']}"))  # fmt: skip
    scored = []
    for variant in walk:
        claim = _claim(files, variant)
        found = value(files, claim, metric) if claim else None
        if found is None:
            row["findings"].append(_finding("no-metric", variant, f"no verdicts to score "
                                            f"{metric} for {variant}"))  # fmt: skip
        scored.append((variant, found))
    if row["findings"]:
        row["path"] = [{"variant": v, "value": None if x is None else str(x),
                        "regressed": None} for v, x in scored]  # fmt: skip
        return row
    baseline = scored[0][1]
    row["baseline"] = str(baseline)
    for variant, found in scored:
        regressed = found < baseline - slack
        row["path"].append({"variant": variant, "value": str(found), "regressed": regressed})
        if regressed and row["first_regressed"] is None:
            row["first_regressed"] = variant
    row["ok"] = True
    return row


__all__ = ["METRICS", "bisect", "path", "value"]
