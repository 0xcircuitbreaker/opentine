"""Name one test for every path of every ``tine`` leaf that a test reaches.

    mkdir trace
    OPENTINE_CLI_PATHS_TRACE=trace uv run pytest -n auto tests
    uv run python scripts/gen_cli_paths.py trace          # rewrites tests/data/cli_paths.json

A trace of a few test files is enough to add or replace entries: an entry the trace does
not improve on is kept while its test exists. ``tests/_cli_paths.py`` says what a path is
and holds each named test to it; what no test reaches goes on ``tests/cli_path_gaps.py``.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def functions(path: Path) -> set[str]:
    """The test functions of one file, as ``name`` or ``Class::name``."""
    found = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        inner = node.body if isinstance(node, ast.ClassDef) else [node]
        prefix = f"{node.name}::" if isinstance(node, ast.ClassDef) else ""
        found |= {prefix + n.name for n in inner
                  if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}  # fmt: skip
    return found


def missing(tests: set[str]) -> set[str]:
    """The test ids among *tests* that name no function in the tree."""
    known: dict[str, set[str]] = {}
    gone = set()
    for test in tests:
        file, _, name = test.partition("::")
        if file not in known:
            path = ROOT / file
            known[file] = functions(path) if path.is_file() else set()
        if name.partition("[")[0] not in known[file]:
            gone.add(test)
    return gone


def choose(rows: list[tuple[str, str, str]]) -> dict[str, dict[str, str]]:
    """The test that reaches fewest paths for each (leaf, path): it is about that one."""
    width: dict[str, int] = {}
    for test, _, _ in rows:
        width[test] = width.get(test, 0) + 1
    best: dict[tuple[str, str], str] = {}
    for test, leaf, path in rows:
        old = best.get((leaf, path))
        if old is None or (width[test], len(test), test) < (width[old], len(old), old):
            best[leaf, path] = test
    data: dict[str, dict[str, str]] = {}
    for (leaf, path), test in sorted(best.items()):
        data.setdefault(leaf, {})[path] = test
    return data


def main(argv: list[str] | None = None) -> int:
    from tests._cli_paths import DATA, leaves

    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("trace", type=Path, help="The directory OPENTINE_CLI_PATHS_TRACE named")
    opts = parser.parse_args(argv)
    rows = {tuple(json.loads(line)) for path in opts.trace.glob("*.jsonl")
            for line in path.read_text("utf-8").splitlines()}  # fmt: skip
    data = json.loads(DATA.read_text("utf-8")) if DATA.is_file() else {}
    gone = missing({test for paths in data.values() for test in paths.values()})
    live = leaves()
    for leaf, paths in choose(sorted(rows)).items():
        kept = {k: v for k, v in data.get(leaf, {}).items() if v not in gone}
        data[leaf] = dict(sorted({**paths, **kept}.items()))
    data = {k: v for k, v in sorted(data.items()) if k in live}
    text = json.dumps(data, indent=1, sort_keys=True) + "\n"
    DATA.write_text(text, encoding="utf-8", newline="\n")
    print(f"{DATA.relative_to(ROOT).as_posix()}: {sum(map(len, data.values()))} paths named")
    return 0


if __name__ == "__main__":
    sys.exit(main())
