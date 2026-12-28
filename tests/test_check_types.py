"""scripts/check_types.py: no new type error, no stale baseline, clean packages stay clean."""

from __future__ import annotations

import importlib.util
from collections import Counter
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
OLD = 'opentine/a.py: Name "x" already defined on line N  [no-redef]'
LINUX = """opentine/a.py:7: error: Name "x" already defined on line 3  [no-redef]
opentine/a.py:7: note: a note is not an error
"""


@pytest.fixture
def script(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("check_types", ROOT / "scripts/check_types.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "BASELINE", tmp_path / "baseline.txt")
    monkeypatch.setattr(module, "run_mypy", lambda: [LINUX])
    module.BASELINE.write_text(OLD + "\n", encoding="utf-8")
    return module


def test_one_position_counts_once_over_platforms_and_twice_over_positions(script):
    windows = LINUX.replace("opentine/", "opentine\\")
    assert script.parse([LINUX, windows]) == Counter({OLD: 1})
    moved = LINUX.replace(":7:", ":9:").replace("line 3", "line 8")
    assert script.parse([LINUX, moved]) == Counter({OLD: 2})


def test_the_listed_errors_pass_and_a_second_identical_one_does_not(script, monkeypatch, capsys):
    assert script.main([]) == 0
    monkeypatch.setattr(script, "run_mypy", lambda: [LINUX, LINUX.replace(":7:", ":9:")])
    assert script.main([]) == 1
    assert "1 type errors that are not in the baseline" in capsys.readouterr().err


def test_a_fixed_entry_fails_until_update_drops_it(script, monkeypatch, capsys):
    monkeypatch.setattr(script, "run_mypy", lambda: [""])
    assert script.main([]) == 1
    assert "--update" in capsys.readouterr().err
    assert script.main(["--update"]) == 0
    assert script.BASELINE.read_bytes() == b""


def test_update_never_adds_a_new_error(script, monkeypatch):
    new = "opentine/b.py:1: error: Bad  [misc]\n"
    monkeypatch.setattr(script, "run_mypy", lambda: [LINUX + new])
    assert script.main(["--update"]) == 1
    assert script.BASELINE.read_text("utf-8") == OLD + "\n"


def test_a_clean_package_may_not_be_listed(script, monkeypatch, capsys):
    row = "opentine/repository/x.py:1: error: Bad  [misc]\n"
    script.BASELINE.write_text("opentine/repository/x.py: Bad  [misc]\n", encoding="utf-8")
    monkeypatch.setattr(script, "run_mypy", lambda: [row])
    assert script.main([]) == 1
    assert "must stay clean" in capsys.readouterr().err


def test_a_mypy_that_fails_to_run_is_not_a_pass(script, monkeypatch):
    module = importlib.util.module_from_spec(script.__spec__)
    script.__spec__.loader.exec_module(module)

    class Broken:
        returncode = 2

        def __init__(self, *args, **kwargs):
            pass

        def communicate(self):
            return ("pyproject.toml: bad option", None)

    monkeypatch.setattr(module.subprocess, "Popen", Broken)
    with pytest.raises(SystemExit, match="exited 2"):
        module.run_mypy()


def test_the_committed_baseline_is_sorted_and_ci_runs_the_check():
    lines = (ROOT / "scripts/mypy-baseline.txt").read_text("utf-8").splitlines()
    assert lines == sorted(lines)
    assert not [line for line in lines if line.startswith("opentine/repository/")]
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"))["jobs"]
    assert "check_types.py" in str(jobs["types"]["steps"])
    assert "types" in jobs["python-tests"]["needs"]
