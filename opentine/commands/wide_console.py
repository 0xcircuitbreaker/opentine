"""The CLI's console: lines are wrapped for a terminal window and nowhere else."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

#: Wider than any line a run prints: a tree or table in a file is never cut.
UNWRAPPED = 1_000_000


class WideConsole(Console):
    """Wraps at the edge of a terminal only: a file or pipe gets whole lines."""

    def _on_terminal(self) -> bool:
        # Not ``is_terminal``: that is Rich's colour decision, which FORCE_COLOR
        # and TTY_COMPATIBLE turn on for a file too.
        try:
            return bool(self.file.isatty())
        except (AttributeError, ValueError):  # a stand-in stream, or a closed one
            return False

    def print(self, *objects: Any, **options: Any) -> None:
        if self._on_terminal() or not all(
            isinstance(item, (str, Text, Table, Tree)) for item in objects
        ):
            return super().print(*objects, **options)
        if all(isinstance(item, (str, Text)) for item in objects):
            options.setdefault("soft_wrap", True)
            return super().print(*objects, **options)
        width, self._width = self._width, UNWRAPPED
        try:
            super().print(*objects, **options)
        finally:
            self._width = width


__all__ = ["WideConsole"]
