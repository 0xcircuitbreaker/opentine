"""``tine exports hf-eval-results|eee`` (0.99): scores linked to verifiable evals.

Each ``--eval DIR`` gives one result: its pass rate, with the eval id and
verdict digest that prove it (:mod:`opentine._exports_scores`). The document
goes to ``--output`` or stdout (byte-exact); ``--verify FILE`` checks a written
one against the same ``--eval`` folders. ``--json`` prints ``tine-cli-exports/1``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

SCORE_VERBS = ("hf-eval-results", "eee")


def add_score_verbs(verbs: argparse._SubParsersAction) -> None:
    helps = {"hf-eval-results": "Eval results for a model hub, each linked to its eval",
             "eee": "Every Eval Ever results, each linked to its eval"}  # fmt: skip
    for name in SCORE_VERBS:
        verb = verbs.add_parser(name, help=helps[name])
        verb.add_argument("--model", metavar="NAME", help="The model the scores are about")
        verb.add_argument("--eval", action="append", default=[], metavar="DIR",
                          help="An eval folder; one result each (repeatable)")  # fmt: skip
        verb.add_argument("--claim", action="append", default=[], metavar="EVAL=SCORE",
                          help="Refuse unless EVAL's recomputed score is SCORE")  # fmt: skip
        verb.add_argument("--output", metavar="PATH", help="Write the document here")
        verb.add_argument("--force", action="store_true", help="Replace an existing --output")
        verb.add_argument("--verify", dest="verify_file", metavar="FILE",
                          help="Check this document instead of writing one")  # fmt: skip
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _claims(values: list[str]) -> dict[str, str]:
    from opentine._export_dsse import ExportError

    out = {}
    for value in values:
        ident, sep, score = value.rpartition("=")
        if not sep or not ident:
            raise ExportError("export.usage", f"--claim {value!r} is EVAL=SCORE")
        out[ident] = score
    return out


def run_scores(args: argparse.Namespace, repo: Any) -> dict[str, Any]:
    from opentine import _exports_scores as es
    from opentine._export_write import write_private
    from opentine._lineage_trust import load_trust
    from opentine.commands.flags import _require_output_slot

    fmt = args.exports_command
    trust = load_trust(repo.path if repo is not None else None)
    evals = [Path(p) for p in args.eval]
    if args.verify_file:
        return es.verify(fmt, Path(args.verify_file).read_bytes(), evals, trust)
    doc = es.build(fmt, args.model or "", evals, trust, _claims(args.claim))
    data = es.encode(doc)
    rows = doc["results"] if fmt == "hf-eval-results" else doc["evaluation_results"]
    row = {"format": fmt, "results": len(rows),
           "bundles": [r["verifiable_bundle"]["bundle"] for r in rows]}  # fmt: skip
    if args.output:
        _require_output_slot(Path(args.output), args.force)
        write_private(Path(args.output), data)
        return {**row, "output": Path(args.output).as_posix()}
    if not args.json:
        sys.stdout.buffer.write(data)  # byte-exact: the same bytes --output writes
        sys.stdout.flush()
    return row


def cmd_scores(args: argparse.Namespace, repo: Any) -> None:
    from opentine._export_dsse import ExportError
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import VERIFICATION_FAILED, error
    from opentine.commands.json import emit

    command = f"exports {args.exports_command}"
    try:
        row = run_scores(args, repo)
    except ExportError as exc:
        code = VERIFICATION_FAILED if args.verify_file else 1
        raise error(str(exc), code, prefix=f"{command}: ", extra={"reason": exc.code}) from exc
    except (OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix=f"{command}: ") from exc
    if args.json:
        emit({"command": command, "schema": "tine-cli-exports/1", "ok": True, **row})
    elif args.verify_file:
        console.print(f"verified: {row['results']} results link their evals", markup=False)
    elif "output" in row:
        console.print(_terminal(f"wrote {row['results']} results: {row['output']}"), markup=False)


__all__ = ["SCORE_VERBS", "add_score_verbs", "cmd_scores", "run_scores"]
