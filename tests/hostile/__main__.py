"""``python -m tests.hostile``: run a sample, a shard or every case, and report the flags."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from tests.hostile import cases, corpus, fixture, runner


def _options(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m tests.hostile", description=__doc__)
    parser.add_argument("--sample", type=int, help="Run only this many cases, chosen by --seed")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--shard", default="0/1", help="Run part I of N (I/N, from 0)")
    parser.add_argument("--only", default="", help="Run only case ids that match this pattern")
    parser.add_argument("--corpus", type=Path, help="Vary the inputs of the calls recorded there")
    parser.add_argument("--mutations", type=int, default=6, help="Variants of each corpus file")
    parser.add_argument("--out", type=Path, help="Append every result here as a JSON line")
    parser.add_argument("--work", type=Path, help="Scratch folder (default: a temporary one)")
    return parser.parse_args(argv)


def _quiet_environment(home: Path) -> None:
    for name in list(os.environ):
        if name.startswith(("XDG", "OPENTINE", "TINE", "GIT", "GH_", "AWS")):
            del os.environ[name]
    os.environ.update(runner.environment(home), TTY_COMPATIBLE="0")


def _plan(opts: argparse.Namespace, work: Path):
    """``(case, tree, cwd, env)`` of every case to run, and the fixture's secrets."""
    index, total = map(int, opts.shard.split("/"))
    ids = fixture.build(work / "template")
    os.chdir(work)
    planted = {"edkey": ids["edkey"]}
    if opts.corpus:
        box = work / "box" / "w"
        plan = corpus.plan(opts.corpus, box, opts.seed, opts.mutations, index, total)
        return (row for row in plan if re.search(opts.only, row[0].id)), planted
    from tests._cli_paths import leaves

    chosen = [c for c in cases.every(leaves(), ids) if re.search(opts.only, c.id)]
    if not hasattr(os, "geteuid") or os.geteuid() == 0:  # root ignores the mode
        chosen = [c for c in chosen if c.kind != "repo-readonly"]
    chosen = cases.shard(chosen, index, total)
    if opts.sample is not None:
        chosen = cases.sample(chosen, opts.sample, opts.seed)
    return ((case, work / "template", ".", {}) for case in chosen), planted


def main(argv: list[str] | None = None) -> int:
    opts = _options(argv)
    out = opts.out.resolve() if opts.out else None
    opts.corpus = opts.corpus.resolve() if opts.corpus else None
    with tempfile.TemporaryDirectory(prefix="tine-hostile-", dir=opts.work) as scratch:
        work = Path(scratch).resolve()
        (work / "home").mkdir()
        _quiet_environment(work / "home")
        runner.warm()
        plan, planted = _plan(opts, work)
        run, flagged = runner.Runner(work, planted), []
        try:
            for case, tree, cwd, env in plan:
                result = run.run(case, tree, cwd, env)
                if out:
                    with open(out, "a", encoding="utf-8") as sink:
                        sink.write(json.dumps(result) + "\n")
                if result["flags"]:
                    flagged.append(result)
                    print(json.dumps(result), flush=True)
        finally:
            runner.remove(run.box)
    print(f"hostile: {run.count} cases, {len(flagged)} flagged (seed {opts.seed})")
    return 1 if flagged or not run.count else 0


if __name__ == "__main__":
    sys.exit(main())
