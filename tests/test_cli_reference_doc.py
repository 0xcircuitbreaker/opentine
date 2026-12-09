"""docs/CLI-REFERENCE.md is generated from the real parser and kept current."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gen_cli_reference.py"
DOC = ROOT / "docs" / "CLI-REFERENCE.md"


def _gen():
    spec = importlib.util.spec_from_file_location("gen_cli_reference", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _source_checkout() -> None:
    if not DOC.is_file():  # pragma: no cover - source checkout only
        pytest.skip("docs/ is not part of an installed distribution")


def test_cli_reference_is_current() -> None:
    assert DOC.read_bytes().decode("utf-8") == _gen().render(), (
        "docs/CLI-REFERENCE.md is stale: run python scripts/gen_cli_reference.py"
    )


def test_render_does_not_depend_on_terminal_width(monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "20")
    narrow = _gen().render()
    monkeypatch.setenv("COLUMNS", "300")
    assert _gen().render() == narrow


def test_check_mode_reports_a_stale_file(tmp_path: Path, monkeypatch) -> None:
    gen = _gen()
    stale = tmp_path / "CLI-REFERENCE.md"
    stale.write_text("old\n", encoding="utf-8")
    monkeypatch.setattr(gen, "TARGET", stale)
    monkeypatch.setattr(gen, "ROOT", tmp_path)
    assert gen.main(["--check"]) == 1
    assert gen.main([]) == 0 and gen.main(["--check"]) == 0


def test_reference_and_readme_agree_on_the_command_count() -> None:
    stated = re.findall(r"`tine` has (\d+) top-level subcommands", DOC.read_text("utf-8"))
    readme = re.findall(r"`tine` ships (\d+) subcommands", (ROOT / "README.md").read_text("utf-8"))
    assert stated and readme and stated == readme
