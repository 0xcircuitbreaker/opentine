"""scripts/check_dead_code.py: unused names fail, and so does an allowance nothing needs."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("vulture")

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def script(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("dead", ROOT / "scripts/check_dead_code.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    return module


def _found(script, files: dict[str, str]) -> set[str]:
    paths = []
    for name, text in files.items():
        path = script.ROOT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return set(script.unused(paths))


def test_an_export_nobody_imports_is_dead_only_in_a_private_module(script):
    text = '"""Doc \x85 string."""\n\n\ndef lost():\n    pass\n\n\n__all__ = [\n    "lost",\n]\n'
    files = {"opentine/_private.py": text, "opentine/public.py": text.replace("lost", "kept")}
    assert _found(script, files) == {"opentine/_private.py:4 lost"}


def test_a_test_counts_as_a_use_and_is_not_reported_itself(script):
    files = {
        "opentine/_a.py": "def helper():\n    pass\n",
        "tests/test_a.py": "from opentine._a import helper\n\n\ndef test_it():\n    helper()\n",
    }
    assert _found(script, files) == set()


def test_a_file_vulture_cannot_parse_is_a_failure(script):
    with pytest.raises((SystemExit, SyntaxError)):
        _found(script, {"tests/test_bad.py": "def broken(:\n"})


def test_unlisted_names_and_stale_allowances_are_errors(script):
    found = {
        "opentine/_a.py:1 do_GET": "method",
        "opentine/_a.py:9 lost": "function",
        "opentine/_b.py:3 do_nothing": "function",  # the allowance is for the other file
    }
    allowed = {"opentine/_a.py:do_*": "why", "opentine/_a.py:gone": "why"}
    assert script.check(found, allowed) == [
        "opentine/_a.py:9 lost: unused function",
        "opentine/_b.py:3 do_nothing: unused function",
        "ALLOWED['opentine/_a.py:gone'] matches nothing unused: drop it",
    ]


def test_ci_runs_it():
    for name in (".github/workflows/ci.yml", "scripts/ci_docker.py"):
        assert "scripts/check_dead_code.py" in (ROOT / name).read_text(encoding="utf-8")
