"""``tine safety compliance sample commit|draw|verify``: seeded report samples (0.96).

``commit --id S --size K --population TEXT --runs LIST --key-file KEY --seed-out FILE``
writes a fresh random seed to FILE (the caller keeps it private until the draw)
and signs only its SHA-256 with the digest of the population LIST
(:mod:`opentine._report_sample`). ``draw --id S --seed FILE --runs LIST``
reveals the seed and selects K runs from LIST (one run id per line), which must
be the committed population; ``verify DOC [--runs LIST]`` recomputes the selection offline and exits
4 when the document is not the sample its commitment fixes.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from opentine import _safe_write

SCHEMA = "tine-cli-report-sample/1"


def add_sample_parser(verbs: Any) -> None:
    sample = verbs.add_parser("sample", help="Seeded report samples that cannot be cherry-picked")
    sub = sample.add_subparsers(dest="sample_command", required=True)
    commit = sub.add_parser("commit", help="Commit to a fresh seed (signs its SHA-256)")
    draw = sub.add_parser("draw", help="Reveal the seed and select the sample")
    check = sub.add_parser("verify", help="Recompute a drawn sample offline")
    for verb in (commit, draw):
        verb.add_argument("--id", required=True, metavar="SAMPLE", help="Sample name")
    commit.add_argument("--size", required=True, type=int, metavar="K", help="Runs to select")
    commit.add_argument(
        "--population",
        required=True,
        metavar="TEXT",
        help="Which runs the sample is drawn from (recorded as signed)",
    )
    commit.add_argument(
        "--runs",
        required=True,
        metavar="FILE",
        help="The population: run ids, one per line (its digest is signed)",
    )
    commit.add_argument("--key", required=True, metavar="KEY", help="Pinned policy key")
    commit.add_argument("--seed-out", required=True, metavar="FILE", help="Where the seed goes")
    draw.add_argument("--seed", required=True, metavar="FILE", help="The committed seed")
    draw.add_argument("--runs", required=True, metavar="FILE", help="Run ids, one per line")
    draw.add_argument("--out", metavar="FILE", help="Also write the sample document here")
    check.add_argument("document", help="A sample document from `draw`")
    check.add_argument("--runs", metavar="FILE", help="The population, listed independently")
    for verb in (commit, draw, check):
        verb.add_argument("--repo", default=".", metavar="PATH", help="Repository")
        verb.add_argument("--at", metavar="TIME", help="YYYY-MM-DDTHH:MM:SSZ (default: now)")
        verb.add_argument("--json", action="store_true", help="Print a JSON object")


def _runs(path: str) -> list[str]:
    text = Path(path).read_bytes().decode("utf-8")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _body(args: argparse.Namespace, repo: Any, now: int) -> tuple[dict[str, Any], list[str], int]:
    import os

    from opentine import _json_shallow, _report_sample
    from opentine._compliance import NOTICE
    from opentine.kernel import canonical_json

    verb = args.sample_command
    if verb == "commit":
        from opentine._key_hygiene import ed25519_private

        key = ed25519_private(args.key)
        seed = os.urandom(32)
        claim = _report_sample.commit_claim(args.id, seed, args.size, args.population, now,
                                            _runs(args.runs))  # fmt: skip
        out = Path(args.seed_out)
        try:
            with _safe_write.open_file(out, "xb") as handle:  # a seed is never overwritten
                handle.write(seed.hex().encode("ascii") + b"\n")
        except FileExistsError:
            raise ValueError(f"{out}: exists; a seed is never overwritten") from None
        try:
            oid = _report_sample.commit(repo, claim, key)
        except BaseException:
            out.unlink()
            raise
        return ({"notice": NOTICE, "commitment": oid, "claim": claim},
                [f"sample {args.id}: seed committed as {oid}; keep {out} until the draw"],
                0)  # fmt: skip
    if verb == "draw":
        seed = bytes.fromhex(Path(args.seed).read_bytes().decode("ascii").strip())
        doc = _report_sample.draw(repo, args.id, seed, _runs(args.runs))
        if args.out:
            _safe_write.write_bytes(Path(args.out), canonical_json(doc))
        return ({"notice": NOTICE, "document": doc, "problems": []},
                [NOTICE, *doc["selected"]], 0)  # fmt: skip
    raw = Path(args.document).read_bytes()
    try:
        doc = _json_shallow.loads(raw)
    except ValueError as exc:
        raise ValueError(f"{args.document}: not JSON: {exc}") from exc
    problems = _report_sample.verify(repo, doc, _runs(args.runs) if args.runs else None)
    lines = [NOTICE, *(problems or ["the sample is the one its committed seed selects"])]
    return {"notice": NOTICE, "document": None, "problems": problems}, lines, 4 if problems else 0


def run(args: argparse.Namespace) -> None:
    from opentine.commands.common import _terminal, console
    from opentine.commands.errors import error
    from opentine.commands.ingest import _now
    from opentine.commands.json import emit
    from opentine.repo import Repo

    try:
        repo = Repo.open(args.repo)
        body, lines, code = _body(args, repo, _now(args))
    except (OSError, ValueError, KeyError) as exc:
        raise error(exc, prefix="compliance sample: ") from exc
    if args.json:
        emit({"command": f"compliance sample {args.sample_command}", "schema": SCHEMA, **body})
    else:
        for line in lines:
            console.print(_terminal(line), markup=False)
    if code:
        raise SystemExit(code)


__all__ = ["SCHEMA", "add_sample_parser", "run"]
