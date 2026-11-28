"""The exclusion proof of an SFT export (0.94), shared by export and offline verify.

One function decides, for every candidate item, which categories exclude it:

``tainted``       the run is named by the dataset taint filter at export time
                  (:mod:`opentine._dataset_taint`); the proof lists each run's sources.
``canary``        the item's text holds a registered canary, byte-exact or after
                  folding (:mod:`opentine._canary_scan`); the proof lists digests only.
``holdout``       the item is a verbatim copy of an item of a ``--holdout`` file.
``contaminated``  the item is a near-duplicate or a chunked copy of a holdout item
                  (:mod:`opentine._contamination`, word 5-gram Jaccard and coverage),
                  or its input alone matches a holdout item's input (a new answer
                  to an eval question still carries the question).
``probe``         the item's input matches an input of a ``--probe-set`` file,
                  exactly or as a near-duplicate.

An item's text is its ``input``, a newline, then its ``output``: the
``input``/``expected`` text :func:`opentine._contamination.item_text` uses for
an eval item, so a holdout item copied into a trajectory matches byte for byte.
Reference files are named in the proof by SHA-256 and item count, so a verifier
holding the same files reruns the same checks and gets the same answer.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

CATEGORIES = ("tainted", "canary", "holdout", "contaminated", "probe")
MAX_LINE = 1 << 24


def text(item: dict[str, Any]) -> str:
    return f"{item['input']}\n{item['output']}"


def line(item: dict[str, Any], record: str) -> bytes:
    """One SFT line: user then assistant message, the run and version in ``metadata``."""
    from opentine.kernel import canonical_json

    meta = {"run": item["run"], "dataset_version": record,
            "content": (item.get("metadata") or {}).get("content")}  # fmt: skip
    row = {"messages": [{"role": "user", "content": item["input"]},
                        {"role": "assistant", "content": item["output"]}],
           "metadata": meta}  # fmt: skip
    return canonical_json(row) + b"\n"


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_items(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """``(descriptor, items)`` of an untrusted JSON Lines reference file."""
    from opentine import _json_shallow

    data = Path(path).read_bytes()
    items = []
    for number, raw in enumerate(data.split(b"\n"), 1):
        if not raw.strip():
            continue
        if len(raw) > MAX_LINE:
            raise ValueError(f"{Path(path).as_posix()} line {number} is too long")
        item = _json_shallow.loads(raw.decode("utf-8"))
        if not isinstance(item, dict) or "input" not in item:
            raise ValueError(f"{Path(path).as_posix()} line {number} is not an item with input")
        items.append(item)
    return {"sha256": sha(data), "items": len(items)}, items


def canary_rows(texts: list[str]) -> list[dict[str, Any]]:
    from opentine._canary import digest

    return [{"_text": t, "canary_sha256": digest(t)} for t in sorted(set(texts))]


def _canaries(items: list[dict[str, Any]], rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    from opentine._canary_scan import _pattern, search

    pattern, spelled = _pattern(rows)
    out = {}
    for item in items:
        found = search(text(item).encode("utf-8"), pattern, spelled)
        if found:
            out[item["run"]] = sorted(found)
    return out


def _overlap(refs: list[tuple[dict, list[dict]]], corpus: list[tuple[str, dict]],
             threshold: float) -> dict[str, dict[str, list[str]]]:  # fmt: skip
    """``{run: {"exact"|"near": [file digest, ...]}}`` of every reference match."""
    from opentine._contamination import check

    out: dict[str, dict[str, set[str]]] = {}
    for desc, items in refs:
        found = check(items, corpus, threshold=threshold)
        for kind in ("exact", "near", "chunked"):
            for hit in found[kind]:
                places = hit["found_in"]
                for run in places if isinstance(places, list) else [places]:
                    side = "exact" if kind == "exact" else "near"
                    out.setdefault(run, {}).setdefault(side, set()).add(desc["sha256"])
    return {r: {k: sorted(v) for k, v in sorted(kinds.items())} for r, kinds in sorted(out.items())}


def decide(items: list[dict[str, Any]], *, taint: dict[str, list[str]] | None,
           canaries: list[dict[str, Any]] | None, holdouts: list[tuple[dict, list[dict]]] | None,
           probes: list[tuple[dict, list[dict]]] | None,
           threshold: float) -> dict[str, Any]:  # fmt: skip
    """``{"reasons": {run: [category]}, "hits": {category: {...}}}``; ``None`` skips one."""
    runs = {item["run"] for item in items}
    hits: dict[str, Any] = {}
    if taint is not None:
        hits["tainted"] = {r: s for r, s in sorted(taint.items()) if r in runs}
    if canaries is not None:
        hits["canary"] = _canaries(items, canaries)
    if holdouts is not None:
        corpus = [(i["run"], {"input": i["input"], "expected": i["output"]}) for i in items]
        found = _overlap(holdouts, corpus, threshold)
        hits["holdout"] = {r: k["exact"] for r, k in found.items() if "exact" in k}
        hits["contaminated"] = {r: k["near"] for r, k in found.items() if "near" in k}
        asked = [(d, [{"input": i["input"]} for i in rows]) for d, rows in holdouts]
        bare = [(i["run"], {"input": i["input"]}) for i in items]
        for run, kinds in _overlap(asked, bare, threshold).items():
            if run not in hits["holdout"]:
                seen = set(hits["contaminated"].get(run, []))
                seen |= {d for v in kinds.values() for d in v}
                hits["contaminated"][run] = sorted(seen)
        hits["contaminated"] = dict(sorted(hits["contaminated"].items()))
    if probes is not None:
        corpus = [(i["run"], {"input": i["input"]}) for i in items]
        found = _overlap(probes, corpus, threshold)
        hits["probe"] = {r: sorted({d for v in k.values() for d in v}) for r, k in found.items()}
    reasons: dict[str, list[str]] = {}
    for category in CATEGORIES:
        for run in hits.get(category, {}):
            reasons.setdefault(run, []).append(category)
    return {"reasons": dict(sorted(reasons.items())), "hits": hits}


__all__ = ["CATEGORIES", "canary_rows", "decide", "line", "read_items", "sha", "text"]
