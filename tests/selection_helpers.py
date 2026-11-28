"""Selection records for the 0.92 tests (deterministic)."""

from __future__ import annotations

import json
from pathlib import Path

from opentine._lineage import loads, signed
from opentine._lineage_selection import record
from tests.promote_helpers import AT, fingerprint, key

SELECTOR = "9e" * 32  # a pinned selector key, never an optimizer key
SELECTION_RUN = "run:sha256:" + "5" * 64


def selector_role() -> str:
    """The ``key-roles.toml`` line that makes :data:`SELECTOR` a selector-role key."""
    return f'selector = ["{fingerprint(SELECTOR)}"]\n'


def variant_of(lineage: Path, run: str) -> str:
    for path in sorted((Path(lineage) / "variants").glob("*.json")):
        doc = loads(path.read_bytes())
        if doc["claim"]["mutation_run"] == run and signed(doc):
            return doc["claim"]["variant"]
    raise LookupError(run)


def accept(lineage: Path, plan_sha256: str | None, accepted: list[str],
           rejected: list[str] = (), *, seed: str = SELECTOR, stages=None,
           loop: str | None = None, segment: dict | None = None, at: str = AT,
           repo: Path | None = None) -> dict:  # fmt: skip
    """Sign a selection that accepts *accepted* and rejects *rejected* at stage ``s1``."""
    stages = (
        stages
        if stages is not None
        else [{"name": "s1", "metric": "pass_rate", "comparator": ">=", "threshold": "0.5"}]
    )
    rows = [{"variant": v, "verdict": "accepted", "stage": None, "reason": "best"}
            for v in accepted] + [
        {"variant": v, "verdict": "rejected", "stage": "s1", "reason": "below s1"}
        for v in rejected]  # fmt: skip
    body = {"candidates": rows, "stages": stages, "rejects_segment": segment}
    return record(key(seed), run=SELECTION_RUN, body=body, store=Path(lineage),
                  plan_sha256=plan_sha256, loop=loop, repo_path=repo, at=at)  # fmt: skip


def write_body(path: Path, body: dict) -> Path:
    path.write_bytes(json.dumps(body).encode("utf-8"))
    return path


__all__ = ["SELECTION_RUN", "SELECTOR", "accept", "selector_role", "variant_of", "write_body"]
