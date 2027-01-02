"""Every advisory pip-audit skips names a package OpenTine itself never imports."""

from __future__ import annotations

import ast
import datetime
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IGNORES = ROOT / ".github" / "pip-audit-ignores.txt"


def _entries() -> list[tuple[str, str, str, str]]:
    rows = []
    for line in IGNORES.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        advisory, package, review_by, reason = line.split(maxsplit=3)
        rows.append((advisory, package, review_by, reason))
    return rows


def _imported_top_levels() -> set[str]:
    names = set()
    for path in (ROOT / "opentine").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names.add(node.module.split(".")[0])
    return names


def test_every_entry_is_well_formed_and_explained():
    rows = _entries()
    assert rows, "no ignores: delete the file and the workflow loop instead"
    for advisory, package, review_by, reason in rows:
        assert re.fullmatch(r"(PYSEC|GHSA|CVE)-[\w-]+", advisory), advisory
        assert re.fullmatch(r"[A-Za-z0-9_.-]+", package), package
        datetime.date.fromisoformat(review_by)  # a real date, so CI can expire it
        assert len(reason) > 20, f"{advisory}: give the reason it is safe to skip"


def test_no_ignored_package_is_imported_by_opentine():
    imported = _imported_top_levels()
    ignored = {package.replace("-", "_").lower() for _, package, _, _ in _entries()}
    assert not ignored & {name.lower() for name in imported}


def test_every_ignored_package_is_still_locked():
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    for advisory, package, _, _ in _entries():
        assert f'\nname = "{package}"\n' in lock, f"{advisory}: {package} is gone, drop the line"
    assert '\nname = "orjson"\n' not in lock
