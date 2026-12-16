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
    # `tine`, `opentine` or `python -m opentine`, then any global flags, then the verb.
    prog = r"(?:\btine|\bopentine|python3? -m opentine)"
    flags = r"(?: --?[\w-]+(?:=\S+)?)*"
    return re.compile(prog + flags + r" (" + "|".join(map(re.escape, words)) + r")(?![\w-])")


def _lines(text: str) -> list[tuple[int, str]]:
    """Lines of *text*, a command continued with a trailing backslash joined into one."""
    out: list[tuple[int, str]] = []
    pending: tuple[int, str] | None = None
    for number, line in enumerate(text.splitlines(), 1):
        if pending is not None:
            number, line = pending[0], pending[1] + " " + line.strip()
        pending = (number, line[:-1].rstrip()) if line.endswith("\\") else None
        if pending is None:
            out.append((number, line))
    if pending is not None:
        out.append(pending)
    return out


def _docs() -> list[Path]:
    found = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    return [p for p in found if not p.relative_to(ROOT).as_posix().startswith(HISTORY)]


def test_docs_do_not_teach_deprecated_spellings() -> None:
    pattern, found = _deprecated(), []
    for path in _docs():
        name = path.relative_to(ROOT).as_posix()
        for number, line in _lines(path.read_text("utf-8")):
            if name in TABLES and line.startswith("|"):
                continue
            found += [f"{name}:{number}: {m.group(0)}" for m in pattern.finditer(line)]
    assert not found, "deprecated spellings in docs (see docs/CLI.md):\n" + "\n".join(found)


@pytest.mark.parametrize(
    "line",
    ["    tine --json exports slsa RUN", "    opentine exports slsa RUN",
     "    python -m opentine --fips exports slsa RUN", "    tine \\\n      exports slsa RUN"],
)  # fmt: skip
def test_the_lint_sees_flags_other_programs_and_continuations(line: str) -> None:
    hits = [m for _, text in _lines(line) for m in _deprecated().finditer(text)]
    assert hits, line


def test_generated_instructions_use_canonical_spellings() -> None:
    from opentine._audit_kit_ae import ae_readme, reproduce_sh
    from opentine._audit_kit_page import report_markdown
    from opentine._exports_scores import HOW

    summary = {
        "runs": [],
        "checks": [],
        "tine_version": "0",
        "ok": True,
        "source": {"kind": "k", "name": "n", "sha256": "0"},
    }
    texts = [HOW.format(fmt=f) for f in ("hf-eval-results", "eee")]
    texts += [reproduce_sh(summary), ae_readme(summary), report_markdown(summary)]
    found = [
        m.group(0) for t in texts for _, line in _lines(t) for m in _deprecated().finditer(line)
    ]
    assert not found, found


def test_a_positional_alias_prints_its_canonical_path_in_usage(capsys) -> None:
    from opentine.cli import main

    for argv in (["plugins", "export", "--help"], ["plugin", "export", "--help"]):
        with pytest.raises(SystemExit):
            main(argv)
        assert "usage: tine plugins " in capsys.readouterr().out
