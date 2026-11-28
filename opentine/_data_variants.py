"""Dataset taints and marks through the variant lineage (0.92).

A variant is marked when a dataset it was evaluated on (the ``dataset`` of a
justifying eval's verdicts) or one of its artifact digests (for example the
training set recorded as an artifact) is tainted or self-generated
(:func:`opentine._data_status.closure`), and every descendant of a marked
variant inherits the mark: a taint never stops at a generation boundary.
Every record of the folder counts, signed or not (a mark only refuses).
"""

from __future__ import annotations

from collections import deque
from typing import Any


def marked(repo: Any, files: dict[str, bytes]) -> list[dict[str, Any]]:
    """``[{"variant", "tainted", "self_generated", "why"}]`` sorted by variant."""
    from opentine._data_status import _graph, closure
    from opentine._lineage_claim import folder_rows

    marks = closure(_graph(repo, None))
    rows = folder_rows(files)
    children: dict[str, set[str]] = {}
    found: dict[str, dict[str, Any]] = {}

    def mark(variant: str, tainted: bool, generated: bool, why: str) -> bool:
        row = found.setdefault(variant, {"variant": variant, "tainted": False,
                                         "self_generated": False, "why": set()})  # fmt: skip
        before = (row["tainted"], row["self_generated"])
        row["tainted"] |= tainted
        row["self_generated"] |= generated
        row["why"].add(why)
        return before != (row["tainted"], row["self_generated"])

    queue: deque[str] = deque()
    for row in rows:
        for parent in row["parents"]:
            children.setdefault(parent, set()).add(row["variant"])
        for kind, ref, _detail in row["evidence"]:
            m = marks.get(ref) if kind in ("dataset", "artifact") else None
            if m and (m["taint"] or m["self_generated"]):
                mark(row["variant"], bool(m["taint"]), bool(m["self_generated"]),
                     f"{kind} {ref}")  # fmt: skip
                queue.append(row["variant"])
    while queue:
        parent = queue.popleft()
        state = found[parent]
        for child in sorted(children.get(parent, ())):
            if mark(child, state["tainted"], state["self_generated"], f"descends from {parent}"):
                queue.append(child)
    return [{**r, "why": sorted(r["why"])} for _, r in sorted(found.items())]


__all__ = ["marked"]
