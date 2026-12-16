"""Examples use the public API only: no ``opentine._*`` module anywhere under examples/."""

from __future__ import annotations

import ast
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _private(module: str) -> bool:
    parts = module.split(".")
    return parts[0] == "opentine" and any(p.startswith("_") for p in parts[1:])


def _offences(path: Path) -> list[str]:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
        else:
            continue
        found += [f"{path.name}:{node.lineno} {n}" for n in names if _private(n)]
    return found


def test_the_guard_sees_private_imports():
    assert _private("opentine._case")
    assert _private("opentine.repository._tlog_note")
    assert not _private("opentine.loops")


def test_no_example_imports_a_private_opentine_module():
    offences = [o for p in sorted(EXAMPLES.rglob("*.py")) for o in _offences(p)]
    assert offences == []


def test_the_public_loop_module_exports_what_the_reference_loop_needs():
    import opentine.loops as loops

    assert all(callable(getattr(loops, name)) for name in loops.__all__)
