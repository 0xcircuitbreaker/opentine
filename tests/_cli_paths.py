"""Which paths of which leaf commands a test drives through ``cli.main``.

Loaded by ``conftest.py`` for the whole suite. A *path* is one of :data:`PATHS`: the
command's real handler ran and ended with exit 0 (``success``) or not (``failure``), as
text or, for the ``json`` pair, with ``--json``. A usage error, ``--help`` and a handler
a test replaced count for nothing.

``tests/data/cli_paths.json`` names one test per leaf and path. A test named there must
still reach what it is named for (checked here, on POSIX, whenever it passes), and
``tests/test_cli_paths.py`` checks that no leaf is missing. With
``OPENTINE_CLI_PATHS_TRACE=DIR`` every path a test reaches is written to DIR, which
``scripts/gen_cli_paths.py`` turns into the data file.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
from pathlib import Path

import pytest

from opentine import cli
from opentine.commands import json_fallback
from opentine.commands.surface import kinds, subparsers, target, typable

PATHS = ("success", "failure", "json", "json-failure")
DATA = Path(__file__).resolve().parent / "data" / "cli_paths.json"
TRACE = "OPENTINE_CLI_PATHS_TRACE"


def leaves() -> dict[str, argparse.ArgumentParser]:
    """Canonical spelling -> parser of every leaf, and of every group that runs bare."""
    root = cli._build_parser()
    found: dict[str, argparse.ArgumentParser] = {}

    def walk(path: tuple[str, ...], parser: argparse.ArgumentParser) -> None:
        parser = target(root, path, parser)
        sub, seen = subparsers(parser), set()
        if path and (sub is None or not sub.required):
            found.setdefault(parser.prog, parser)
        for name in typable(path, sub.choices) if sub else ():
            child = sub.choices[name]
            if id(child) not in seen:
                seen.add(id(child))
                walk((*path, name), child)
        for word, child, _ in kinds(root, path):
            walk((*path, word), child)

    walk((), root)
    return found


def cited(data: dict[str, dict[str, str]]) -> dict[str, set[tuple[str, str]]]:
    """Test id -> the (leaf, path) pairs the data file names it for."""
    tests: dict[str, set[tuple[str, str]]] = {}
    for leaf, paths in data.items():
        for path, test in paths.items():
            tests.setdefault(test, set()).add((leaf, path))
    return tests


class Recorder:
    """What the running test reached; one per process, installed around ``cli``."""

    def __init__(self) -> None:
        self.on = False
        self.reached: set[tuple[str, str]] = set()
        self._calls: list[dict] = []  # a command may run another through cli.main

    def install(self) -> None:
        choose = argparse._SubParsersAction.__call__
        resolve, dispatch = cli.resolve, json_fallback.dispatch
        state = {"prog": ""}

        @functools.wraps(choose)
        def chosen(action, parser, namespace, values, option_string=None):
            child = action.choices.get(values[0]) if values else None
            state["prog"] = getattr(child, "prog", "")
            return choose(action, parser, namespace, values, option_string)

        @functools.wraps(resolve)
        def resolved(parser, args):
            handler, args, via_repo = resolve(parser, args)
            module = getattr(handler, "__module__", None) or ""
            if self._calls and module.partition(".")[0] == "opentine":
                self._calls[-1]["leaf"] = state["prog"] or None
            return handler, args, via_repo

        @functools.wraps(dispatch)
        def dispatched(args, run):
            call = {"leaf": None}
            self._calls.append(call)
            code: object = "raised"
            try:
                dispatch(args, run)
                code = 0
            except SystemExit as exc:
                code = exc.code or 0
                raise
            finally:
                self._calls.pop()
                if self.on and call["leaf"] and code != "raised":
                    path = "failure" if code else "success"
                    self.reached.add((call["leaf"], path))
                    if getattr(args, "json", False):
                        self.reached.add((call["leaf"], "json-failure" if code else "json"))

        argparse._SubParsersAction.__call__ = chosen
        cli.resolve, json_fallback.dispatch = resolved, dispatched


RECORDER = Recorder()
RECORDER.install()
CITED = cited(json.loads(DATA.read_text("utf-8"))) if DATA.is_file() else {}


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    RECORDER.reached = set()
    RECORDER.on = True
    try:
        outcome = yield
    finally:
        RECORDER.on = False
    if outcome.excinfo is not None:
        return
    if folder := os.environ.get(TRACE):
        rows = [[item.nodeid, leaf, path] for leaf, path in sorted(RECORDER.reached)]
        with open(Path(folder) / f"{os.getpid()}.jsonl", "a", encoding="utf-8") as sink:
            sink.writelines(json.dumps(row) + "\n" for row in rows)
    elif os.name == "posix" and (missing := CITED.get(item.nodeid, set()) - RECORDER.reached):
        outcome.force_exception(AssertionError(
            f"tests/data/cli_paths.json names this test for {sorted(missing)}, which it no "
            "longer reaches: name another test there, or write one"))  # fmt: skip
