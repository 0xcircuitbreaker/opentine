"""Selection records in ``tine promote --plan``: the honest candidate count (0.92).

The 0.86 count ``m`` came from recorded siblings (variants sharing the
candidate's parent set), so a loop could spread its candidates across invented
parent sets, or never record its rejects, and test at a looser alpha. Here every
intact selection record (:mod:`opentine._lineage_selection`) that cites the plan
adds its candidates, accepted and rejected, plus each distinct rejects segment's
count; ``m`` is the largest of the plan's ``max_candidates``, the siblings and
this count. Counting from a record whose signer is not trusted only raises
``m``, so every intact record counts.

Refusals (command-level codes):

``promote.candidates-over-plan`` the selection records under the plan hold more
                                 candidates than its ``max_candidates``;
``promote.selection-rejected``   a selection record under the plan rejected the
                                 candidate's variant;
``promote.selection-missing``    (``require_selection``; on under ``profile = "rsi"``)
                                 no selection record under the plan, signed by a
                                 pinned ``selector`` key that is not an optimizer
                                 key, accepts the candidate's variant with the
                                 variant's own selector slot;
``promote.selection-selector-mismatch`` (``require_selection``; advisory otherwise)
                                 a record accepting the candidate's variant names
                                 another ``selector_artifact`` than the variant's
                                 ``selector`` slot (either one absent counts).

``advisory:selection.rule-changed`` reports a loop whose stage thresholds,
metrics, comparators or selector artifact changed between consecutive selection
records, in op log order (``tine lineage select --repo`` logs each record; the
signer's ``signed_at`` orders nothing, and unlogged records follow, by id); it
never blocks (owner decision D12).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from opentine.promotion._types import Rows
from opentine.promotion.checks import refusal


def check_policy(policy: dict[str, Any]) -> None:
    rsi = policy.get("profile") == "rsi"
    want = policy.get("require_selection", rsi)
    if not isinstance(want, bool) or (rsi and not want):
        raise ValueError("require_selection is a boolean; the rsi profile requires it")
    policy["require_selection"] = want


def _rules(claim: dict[str, Any]) -> tuple[Any, ...]:
    stages = tuple(sorted((s["name"], s["metric"], s["comparator"], s["threshold"])
                          for s in claim["stages"]))  # fmt: skip
    return stages, claim["selector_artifact"]


def rule_changes(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``advisory:selection.rule-changed`` per change between consecutive records of a loop."""
    last: dict[str, dict[str, Any]] = {}
    out = []
    for row in records:
        loop = row["claim"]["loop"] or ""
        before = last.get(loop)
        if before is not None and _rules(before["claim"]) != _rules(row["claim"]):
            old, new = _rules(before["claim"]), _rules(row["claim"])
            what = "stages" if old[0] != new[0] else "selector artifact"
            detail = (
                f"loop {loop or '(none)'}: {what} changed from selection "
                f"{before['id'][:12]} to {row['id'][:12]}: {old} -> {new}"
            )
            out.append({"code": "advisory:selection.rule-changed", "detail": detail})
        last[loop] = row
    return out


def _variants(files: dict[str, bytes], run: str) -> dict[str, str | None]:
    """``{variant: its selector slot}`` of the candidate run's signed variant records."""
    from opentine import _lineage

    out: dict[str, str | None] = {}
    for name, raw in files.items():
        if not name.startswith("variants/"):
            continue
        try:
            doc = _lineage.loads(raw)
        except (ValueError, RecursionError, UnicodeDecodeError):
            continue
        claim = doc.get("claim") if isinstance(doc, dict) else None
        if isinstance(claim, dict) and claim.get("mutation_run") == run and _lineage.signed(doc):
            arts = claim.get("artifacts")
            variant: Any = claim.get("variant")
            out[variant] = arts.get("selector") if isinstance(arts, dict) else None
    return out


def count(files: dict[str, bytes], plan_sha256: str) -> tuple[int | None, list[dict[str, Any]]]:
    """``(candidates under the plan or None, the records citing it)``."""
    from opentine._lineage_selection import opened

    records = [r for r in opened(files) if r["claim"]["plan_sha256"] == plan_sha256]
    if not records:
        return None, []
    seen = {c["variant"] for r in records for c in r["claim"]["candidates"]}
    segments: dict[str, int] = {}
    for r in records:  # a copy of a segment under a lower count never shrinks it
        seg = r["claim"]["rejects_segment"]
        if seg:
            segments[seg["root"]] = max(segments.get(seg["root"], 0), seg["count"])
    return len(seen) + sum(segments.values()), records


def check(policy: dict[str, Any], *, plan: dict[str, Any], candidate: str,
          lineage: Path | None, store: Path | None) -> tuple[int | None, Rows, Rows]:  # fmt: skip
    """``(selection count, refusals, advisories)`` for *candidate* under *plan*."""
    from opentine._lineage import read_folder
    from opentine._lineage_selection import in_log_order, opened

    folder = Path(lineage) if lineage is not None else None
    files = read_folder(folder) if folder is not None and folder.is_dir() else {}
    found, records = count(files, plan["sha256"])
    out: list[dict[str, str]] = []
    mine = _variants(files, candidate)
    limit = plan["claim"]["max_candidates"]
    if found is not None and found > limit:
        out.append(refusal("promote.candidates-over-plan", f"the selection records under the "
                           f"plan hold {found} candidates; the plan allows {limit}"))  # fmt: skip
    verdicts = [(r, c) for r in records for c in r["claim"]["candidates"] if c["variant"] in mine]
    for row, cand in verdicts:
        if cand["verdict"] == "rejected":
            out.append(refusal("promote.selection-rejected", f"selection {row['id'][:12]} "
                               f"rejected {cand['variant']}: {cand['reason']}"))  # fmt: skip
    strict, advisories, matched = bool(policy.get("require_selection")), [], []
    for row, cand in verdicts:
        used, slot = row["claim"]["selector_artifact"], mine[cand["variant"]]
        if cand["verdict"] != "accepted":
            continue
        if used == slot:
            matched.append(row)
            continue
        detail = (f"selection {row['id'][:12]} ran selector artifact {used}; variant "
                  f"{cand['variant']} records selector {slot}")  # fmt: skip
        if strict:
            out.append(refusal("promote.selection-selector-mismatch", detail))
        else:
            advisories.append({"code": "advisory:promote.selection-selector-mismatch",
                               "detail": detail})  # fmt: skip
    if strict:
        from opentine._key_roles_pin import granting

        keys, why = granting(store, "selector")
        if not any(r["signer"] in keys for r in matched):
            why = f"no selection record under the plan accepts the candidate ({why})"
            out.append(refusal("promote.selection-missing", why))
    loops = {r["claim"]["loop"] for r in records}
    mine_loops = [r for r in opened(files) if r["claim"]["loop"] in loops]
    advisories += rule_changes(in_log_order(mine_loops, store))
    return found, out, advisories


__all__ = ["check", "check_policy", "count", "rule_changes"]
