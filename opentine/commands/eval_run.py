"""``tine eval run``: check the outputs against their runs, score them, record the result."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from opentine import _json_shallow


def _outputs(path: str | None) -> dict[str, dict[str, Any]] | None:
    if not path:
        return None
    from opentine._eval_coverage import keyed_outputs

    rows = [
        _json_shallow.loads(line)
        for line in Path(path).read_text("utf-8").splitlines()
        if line.strip()
    ]
    return keyed_outputs(rows)  # 0.86: an "epoch" names ID@eK


def run_scored(args: argparse.Namespace) -> dict[str, Any]:
    from opentine._eval_dataset import read_jsonl
    from opentine._eval_result import Scored, open_store
    from opentine._eval_run import run_eval
    from opentine._eval_scorers import parse
    from opentine._holdout_query import LINEAGE_RE
    from opentine._signing_keys import ed25519_private_from_file

    if args.lineage is not None and not LINEAGE_RE.fullmatch(args.lineage):
        raise ValueError(f"--lineage must match {LINEAGE_RE.pattern}")  # before anything is signed
    prompt = Path(args.judge_prompt).read_text("utf-8") if args.judge_prompt else None
    rubric = Path(args.judge_rubric).read_bytes().decode("utf-8") if args.judge_rubric else None
    from opentine.commands.eval_scorer import build

    scorer, advisories = build(args, lambda: (
        parse(args.scorer, prompt=prompt, rubric=rubric)
        if args.scorer.startswith("llm-judge:") else parse(args.scorer)))  # fmt: skip
    key = ed25519_private_from_file(args.key, signer=False)
    if args.holdout:
        from opentine._eval_holdout import refuse_touched

        refuse_touched(args, read_jsonl(Path(args.dataset)), _outputs(args.outputs))
    from opentine.commands.eval_plan import run_options

    items, outputs = read_jsonl(Path(args.dataset)), _outputs(args.outputs)
    options = {"default_run": args.default_run, **run_options(args, items)}
    scored = Scored(open_store(args.repo), items, outputs, **options)
    summary = run_eval(items, scorer, key, Path(args.out), threshold=args.threshold,
                       outputs=outputs, created_at=args.created_at, **options)  # fmt: skip
    summary = scored.record(Path(args.out), key, summary)
    advisories = advisories + summary["advisories"]
    found = scorer.config.get("closure")
    if found is not None:
        from opentine._scorer_closure import closure_digest

        summary["closure"] = closure_digest(found)
        summary["isolation"] = found["isolation"]["level"]
    from opentine._eval_holdout import record_queries

    summary["holdout_queries"] = record_queries(args, key, summary)  # 0.86
    return {**summary, "advisories": advisories}


__all__ = ["run_scored"]
