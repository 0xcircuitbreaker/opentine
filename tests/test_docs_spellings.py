"""docs/CLI.md's spellings table is generated, and docs teach canonical spellings.

The table comes from the alias table in code (scripts/gen_cli_spellings.py).
Outside the deprecation tables, a doc that spells a command the deprecated way
fails here: the reader would copy a command that prints a deprecation notice.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

from opentine.commands.aliases import table

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gen_cli_spellings.py"
DOC = ROOT / "docs" / "CLI.md"

# The deprecation tables: rows of these files may name deprecated spellings.
TABLES = {"docs/CLI.md", "docs/DEPRECATION.md"}
# History, not instructions: release notes, the roadmap and past design notes.
HISTORY = ("CHANGELOG.md", "docs/ROADMAP.md", "docs/history/", "docs/design/")


def _gen():
    spec = importlib.util.spec_from_file_location("gen_cli_spellings", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _source_checkout() -> None:
    if not DOC.is_file():  # pragma: no cover - source checkout only
        pytest.skip("docs/ is not part of an installed distribution")


def test_spellings_table_is_current() -> None:
    current = DOC.read_text("utf-8")
    assert _gen().render(current) == current, (
        "docs/CLI.md spellings table is stale: run python scripts/gen_cli_spellings.py"
    )


def test_spellings_table_has_one_row_per_alias() -> None:
    rows = [line for line in _gen().table().splitlines()[2:]]
    assert len(rows) == len(table())
    olds = [row.split(" | ")[1] for row in rows]
    assert len(olds) == len(set(olds)), "an old spelling is listed twice"


def test_check_mode_reports_a_stale_table(tmp_path: Path, monkeypatch) -> None:
    gen = _gen()
    stale = tmp_path / "CLI.md"
    stale.write_text(f"intro\n\n{gen.BEGIN}\n| old |\n{gen.END}\n\nrest\n", encoding="utf-8")
    monkeypatch.setattr(gen, "TARGET", stale)
    monkeypatch.setattr(gen, "ROOT", tmp_path)
    assert gen.main(["--check"]) == 1
    assert gen.main([]) == 0 and gen.main(["--check"]) == 0
    assert stale.read_text("utf-8").endswith(f"{gen.END}\n\nrest\n")


def _deprecated() -> re.Pattern[str]:
    words = sorted((" ".join(r.old) for r in table() if r.deprecated), key=len, reverse=True)
    return re.compile(r"\btine (" + "|".join(map(re.escape, words)) + r")(?![\w-])")


def _docs() -> list[Path]:
    found = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    return [p for p in found if not p.relative_to(ROOT).as_posix().startswith(HISTORY)]


def test_docs_do_not_teach_deprecated_spellings() -> None:
    pattern, found = _deprecated(), []
    for path in _docs():
        name = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text("utf-8").splitlines(), 1):
            if name in TABLES and line.startswith("|"):
                continue
            found += [f"{name}:{number}: {m.group(0)}" for m in pattern.finditer(line)]
    assert not found, "deprecated spellings in docs (see docs/CLI.md):\n" + "\n".join(found)
