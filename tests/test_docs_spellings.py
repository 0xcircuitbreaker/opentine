"""docs/CLI.md's spellings tables are generated, and docs teach canonical spellings.

The tables come from the alias table and the removed map in code
(scripts/gen_cli_spellings.py). Outside those tables, a doc or a string the CLI
prints that spells a command removed in 0.99.16 fails here: the reader would
copy a command that exits 2.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

from opentine.commands.aliases import table
from opentine.commands.removed import REMOVED, match

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "gen_cli_spellings.py"
DOC = ROOT / "docs" / "CLI.md"

# The removed tables: rows of these files may name removed spellings.
TABLES = {"docs/CLI.md", "docs/DEPRECATION.md"}
# History, not instructions: release notes, the roadmap, past design notes and the
# deprecation policy (§5.3 records what was removed and why).
HISTORY = (
    "CHANGELOG.md", "docs/ROADMAP.md", "docs/history/", "docs/design/", "docs/DEPRECATION.md",
)  # fmt: skip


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


def test_removed_table_has_one_row_per_removed_spelling() -> None:
    rows = _gen().removed_table().splitlines()[2:]
    assert len(rows) == len(REMOVED)
    for path in (DOC, ROOT / "docs" / "DEPRECATION.md"):
        assert _gen().removed_table() in path.read_text("utf-8"), path


def test_check_mode_reports_a_stale_table(tmp_path: Path, monkeypatch) -> None:
    gen = _gen()
    body = f"{gen.BEGIN}\n| old |\n{gen.END}\n\n{gen.BEGIN_REMOVED}\n| old |\n{gen.END_REMOVED}\n"
    stale, policy = tmp_path / "CLI.md", tmp_path / "DEPRECATION.md"
    stale.write_text(f"intro\n\n{body}\nrest\n", encoding="utf-8")
    policy.write_text(f"{gen.BEGIN_REMOVED}\n{gen.END_REMOVED}\n", encoding="utf-8")
    monkeypatch.setattr(gen, "TARGET", stale)
    monkeypatch.setattr(gen, "POLICY", policy)
    monkeypatch.setattr(gen, "ROOT", tmp_path)
    assert gen.main(["--check"]) == 1
    assert gen.main([]) == 0 and gen.main(["--check"]) == 0
    assert stale.read_text("utf-8").endswith(f"{gen.END_REMOVED}\n\nrest\n")


def _deprecated() -> re.Pattern[str]:
    words = sorted((" ".join(old) for old in REMOVED), key=len, reverse=True)
    # `tine`, `opentine` or `python -m opentine`, then any global flags, then the verb.
    prog = r"(?:(?<![\w./-])tine|(?<![\w./-])opentine|python3? -m opentine)"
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


def _removed_uses(pattern: re.Pattern[str], line: str) -> list[re.Match[str]]:
    """Matches that spell a removed command; permanent argv under one (``tine monitor
    gate``, the agent-hook argv) is not removed."""
    return [m for m in pattern.finditer(line) if match(line[m.start(1) :].split("`")[0].split())]


def test_permanent_hook_argv_is_not_a_removed_spelling() -> None:
    line = "run `tine monitor gate --config m.toml`, not `tine monitor` or `tine organism list`"
    hits = [m.group(1) for m in _removed_uses(_deprecated(), line)]
    assert hits == ["monitor", "organism"]


def test_docs_do_not_teach_removed_spellings() -> None:
    pattern, found = _deprecated(), []
    for path in _docs():
        name = path.relative_to(ROOT).as_posix()
        for number, line in _lines(path.read_text("utf-8")):
            if name in TABLES and line.startswith("|"):
                continue
            found += [f"{name}:{number}: {m.group(0)}" for m in _removed_uses(pattern, line)]
    assert not found, "removed spellings in docs (see docs/CLI.md):\n" + "\n".join(found)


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

    with pytest.raises(SystemExit):
        main(["plugins", "export", "--help"])
    assert "usage: tine plugins " in capsys.readouterr().out


def _source_strings() -> list[tuple[str, int, str]]:
    import ast

    skip = {"opentine/commands/removed.py"}  # the removed -> new map itself
    found = []
    for path in sorted((ROOT / "opentine").rglob("*.py")):
        name = path.relative_to(ROOT).as_posix()
        if name in skip or name.startswith("opentine/schemas/"):  # frozen schema text
            continue
        tree = ast.parse(path.read_text("utf-8"))
        docs = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }  # fmt: skip
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) not in docs:
                    found.append((name, node.lineno, node.value))
    return found


def test_no_string_the_cli_prints_names_a_removed_spelling() -> None:
    pattern = _deprecated()
    found = [
        f"{name}:{line}: {m.group(0)}"
        for name, line, text in _source_strings()
        for m in pattern.finditer(text)
        if "opentine integrity digest" not in text  # the SPEC term, not a command
    ]
    assert not found, "\n".join(found)
