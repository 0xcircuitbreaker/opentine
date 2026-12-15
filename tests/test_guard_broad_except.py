"""C5 lint: no broad ``except`` in the promotion, oversight and hold modules.

A catch-all there turns a corrupt record into "absent", and an absent rejection
or taint reads as permission. Each site names the errors it means instead.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "opentine"
GUARDED = [
    *sorted((ROOT / "promotion").glob("*.py")),
    *sorted(ROOT.glob("_oversight*.py")),
    *sorted(ROOT.glob("*_hold.py")),
    *sorted(ROOT.glob("*_holds.py")),
    ROOT / "repository" / "_holds.py",
    ROOT / "coord" / "_loop_hold.py",
    ROOT / "commands" / "hold.py",
    ROOT / "commands" / "oversight.py",
    ROOT / "commands" / "promote.py",
]
BROAD = {"Exception", "BaseException"}
# The queue *view* warns about a failing source and lists the rest (0.76); the
# promotion gate never reads it. Every other site must name its errors.
ALLOWED = {("_oversight_queue.py", "_isolated")}


def broad_handlers(source: str) -> list[tuple[int, str]]:
    """``(line, enclosing function)`` of every bare or ``Exception``-wide handler."""
    found: list[tuple[int, str]] = []

    def names(node: ast.expr | None) -> set[str]:
        if node is None:
            return {"Exception"}  # a bare except
        parts = node.elts if isinstance(node, ast.Tuple) else [node]
        return {p.id if isinstance(p, ast.Name) else getattr(p, "attr", "") for p in parts}

    def walk(node: ast.AST, func: str) -> None:
        for child in ast.iter_child_nodes(node):
            inner = func
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = child.name
            if isinstance(child, ast.ExceptHandler) and names(child.type) & BROAD:
                found.append((child.lineno, func))
            walk(child, inner)

    walk(ast.parse(source), "<module>")
    return found


def test_the_guarded_modules_exist():
    assert all(path.is_file() for path in GUARDED)
    assert len(GUARDED) >= 20


def test_no_broad_except_in_promotion_oversight_or_hold_modules():
    bad = [
        f"{path.relative_to(ROOT.parent).as_posix()}:{line} ({func})"
        for path in GUARDED
        for line, func in broad_handlers(path.read_text("utf-8"))
        if (path.name, func) not in ALLOWED
    ]
    assert bad == []


def test_the_allowlist_has_no_stale_entries():
    seen = {
        (path.name, func)
        for path in GUARDED
        for _line, func in broad_handlers(path.read_text("utf-8"))
    }
    assert seen == ALLOWED


def test_an_injected_broad_except_is_caught():
    clean = "def f():\n    try:\n        g()\n    except (OSError, ValueError):\n        pass\n"
    assert broad_handlers(clean) == []
    for spelling in ("except Exception:", "except:", "except (KeyError, Exception) as e:",
                     "except builtins.BaseException:"):  # fmt: skip
        injected = clean.replace("except (OSError, ValueError):", spelling)
        assert broad_handlers(injected) == [(4, "f")], spelling
