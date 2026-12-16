"""Examples use the public API only: no ``opentine._*`` module anywhere under examples/."""

from __future__ import annotations

import ast
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _private(module: str) -> bool:
    parts = module.split(".")
    return parts[0] == "opentine" and any(p.startswith("_") for p in parts[1:])


def _dynamic_import(node: ast.AST) -> bool:
    """``importlib.import_module("...")`` or ``__import__("...")`` with a literal name."""
    if not isinstance(node, ast.Call) or not node.args:
        return False
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    first = node.args[0]
    return name in {"import_module", "__import__"} and (
        isinstance(first, ast.Constant) and isinstance(first.value, str)
    )


def _offences(path: Path) -> list[str]:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
        elif _dynamic_import(node):
            names = [node.args[0].value]
        else:
            continue
        found += [f"{path.name}:{node.lineno} {n}" for n in names if _private(n)]
    return found


def test_the_guard_sees_private_imports():
    assert _private("opentine._case")
    assert _private("opentine.repository._tlog_note")
    assert not _private("opentine.loops")


def test_the_guard_sees_dynamic_private_imports(tmp_path):
    src = tmp_path / "case.py"
    src.write_text(
        "import importlib\n"
        "importlib.import_module('opentine._case')\n"
        "__import__('opentine.repository._tlog_note')\n"
        "importlib.import_module('opentine.loops')\n",
        "utf-8",
    )
    assert [o.split(" ", 1)[1] for o in _offences(src)] == [
        "opentine._case",
        "opentine.repository._tlog_note",
    ]


def test_no_example_imports_a_private_opentine_module():
    offences = [o for p in sorted(EXAMPLES.rglob("*.py")) for o in _offences(p)]
    assert offences == []


def test_the_public_loop_module_exports_what_the_reference_loop_needs():
    import opentine.loops as loops

    assert all(callable(getattr(loops, name)) for name in loops.__all__)
