"""``python -m tests.packfuzz``: fuzz both pack readers and keep what they get wrong."""

from __future__ import annotations

import argparse
import hashlib
import sys
import time
from pathlib import Path

from tests.packfuzz import compare

BATCH = 1000


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.packfuzz", description=__doc__)
    stop = parser.add_mutually_exclusive_group(required=True)
    stop.add_argument("--count", type=int, help="Stop after this many packs")
    stop.add_argument("--minutes", type=float, help="Stop after this long")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--start", type=int, default=0, help="Index of the first pack")
    parser.add_argument("--cost-every", type=int, default=5, help="Measure the cost of 1 in N")
    parser.add_argument("--require-ts", action="store_true", help="Fail without the TS build")
    parser.add_argument("--crashes", type=Path, default=Path("fuzz-crashes"),
                        help="Keep each pack a reader gets wrong below here")  # fmt: skip
    opts = parser.parse_args(argv)
    if missing := compare.typescript():
        print(f"packfuzz: {missing}")
        if opts.require_ts:
            return 2
    end = None if opts.minutes is None else time.monotonic() + 60 * opts.minutes
    at, wrong = opts.start, 0
    last = None if opts.count is None else opts.start + opts.count
    while (last is None or at < last) and (end is None or time.monotonic() < end):
        size = BATCH if last is None else min(BATCH, last - at)
        batch = range(at, at + size)
        at += size
        for p in compare.problems(opts.seed, batch, ts=not missing, cost_every=opts.cost_every):
            wrong += 1
            folder = opts.crashes / "pack"
            folder.mkdir(parents=True, exist_ok=True)
            name = hashlib.sha256(p["pack"]).hexdigest()[:16]
            (folder / f"{name}.bin").write_bytes(p["pack"])
            line = f"seed {opts.seed} index {p['index']} ({p['format']}): {p['why']}"
            (folder / f"{name}.txt").write_text(line + "\n", encoding="utf-8")
            print(f"packfuzz: {line}", flush=True)
    done = at - opts.start
    print(f"packfuzz: seed {opts.seed}, {done} packs, {wrong} problems", flush=True)
    return 1 if wrong or not done else 0


if __name__ == "__main__":
    sys.exit(main())
