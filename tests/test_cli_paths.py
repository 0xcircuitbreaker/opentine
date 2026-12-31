"""Every leaf command has an end-to-end success, failure and ``--json`` test.

The parser is walked, so a new command fails here until ``tests/data/cli_paths.json``
names a test for each of its paths; ``tests/_cli_paths.py`` checks that a named test
really gets there. The exceptions are in ``tests/cli_path_gaps.py``.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import pytest

from tests._cli_paths import CITED, DATA, PATHS, Recorder, cited, leaves
from tests.cli_path_gaps import CEILING, GAPS

ROOT = Path(__file__).resolve().parents[1]
NAMED = json.loads(DATA.read_text("utf-8"))
HOW = ("write one, then record it: OPENTINE_CLI_PATHS_TRACE=DIR pytest FILE && "
       "python scripts/gen_cli_paths.py DIR")  # fmt: skip


def _script():
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" / "gen_cli_paths.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def untested(names, named: dict, gaps: dict) -> list[str]:
    return [f"{leaf}: no {path} test" for path in PATHS for leaf in sorted(names)
            if path not in named.get(leaf, {}) and leaf not in gaps[path]]  # fmt: skip


def test_every_leaf_has_a_test_for_each_path():
    missing = untested(leaves(), NAMED, GAPS)
    assert not missing, f"{missing}\n{HOW}"


def test_a_new_command_without_tests_is_reported():
    found = untested([*leaves(), "tine brand-new"], NAMED, GAPS)
    assert found == [f"tine brand-new: no {path} test" for path in PATHS]


@pytest.mark.parametrize("path", PATHS)
def test_the_list_of_gaps_only_shrinks(path):
    covered = sorted(leaf for leaf in GAPS[path] if path in NAMED.get(leaf, {}))
    assert not covered, f"tested now: remove from GAPS[{path!r}] and lower CEILING: {covered}"
    assert set(GAPS[path]) <= set(leaves()), "no such command"
    assert len(GAPS[path]) == CEILING[path], "CEILING is the number of gaps, and may only fall"


def test_every_named_test_and_command_exists():
    assert set(NAMED) <= set(leaves())
    assert _script().missing(set(CITED)) == set(), HOW


def test_the_recorder_tells_paths_apart(monkeypatch, tmp_path, capsys):
    from opentine import cli
    from opentine.commands import json_fallback

    monkeypatch.chdir(tmp_path)
    recorder = Recorder()
    monkeypatch.setattr("tests._cli_paths.argparse._SubParsersAction.__call__",
                        argparse._SubParsersAction.__call__)  # fmt: skip
    monkeypatch.setattr(cli, "resolve", cli.resolve)
    monkeypatch.setattr(json_fallback, "dispatch", json_fallback.dispatch)
    recorder.install()
    recorder.on = True
    for argv in (["schema", "list", "--json"], ["show", "nothing"], ["ls", "--help"],
                 ["show", "--no-such-option"]):  # fmt: skip
        try:
            cli.main(argv)
        except SystemExit:
            pass
    assert recorder.reached == {
        ("tine schema list", "success"), ("tine schema list", "json"), ("tine show", "failure")
    }  # fmt: skip


def test_the_generator_keeps_a_named_test_and_prefers_the_narrowest():
    script = _script()
    rows = [("t.py::wide", "tine a", "success"), ("t.py::wide", "tine b", "success"),
            ("t.py::narrow", "tine a", "success")]  # fmt: skip
    chosen = script.choose(rows)
    assert chosen == {"tine a": {"success": "t.py::narrow"}, "tine b": {"success": "t.py::wide"}}
    assert cited(chosen) == {"t.py::narrow": {("tine a", "success")},
                             "t.py::wide": {("tine b", "success")}}  # fmt: skip
    here = "tests/test_cli_paths.py::"
    assert script.missing({here + "test_every_named_test_and_command_exists[x]"}) == set()
    assert script.missing({here + "gone", "tests/no.py::x"}) == {here + "gone", "tests/no.py::x"}
