"""The last filter in front of a terminal: no stored text can control it.

Commands clean what they print (:func:`~opentine.commands.text.plain_text`,
``common._terminal``). This wraps ``sys.stdout`` and ``sys.stderr`` for a verb when they
are a terminal, so a line some command forgot is still cleaned: only text, line breaks,
tabs and colour (SGR) sequences pass. A pipe or a file gets the exact bytes.

``tine run``, ``replay`` and ``resume`` may run the user's own script in this process, and
that script owns the terminal, so they are left alone.
"""

from __future__ import annotations

import contextlib
import re
import sys
from collections.abc import Iterator
from typing import Any

from opentine.commands.text import plain_text

SCRIPTS = frozenset({"run", "replay", "resume"})
_COLOUR = re.compile(r"(\x1b\[[0-9;:]*m)")


def clean(text: str) -> str:
    """*text* without anything a terminal acts on, except line breaks, tabs and colour."""
    if text.isascii() and text.isprintable():
        return text
    pieces = _COLOUR.split(text)  # colour sequences are the odd pieces
    return "".join(p if i % 2 else plain_text(p, keep="\n\t") for i, p in enumerate(pieces))


class GuardedStream:
    """A text stream that cleans what is written and is otherwise the stream it wraps."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        self._stream.write(clean(text))
        return len(text)

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _is_terminal(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):  # no stream, or a closed one
        return False


@contextlib.contextmanager
def guarded_terminal(command: str | None) -> Iterator[None]:
    """Guard both streams while one verb runs."""
    held = sys.stdout, sys.stderr
    if command not in SCRIPTS:
        sys.stdout, sys.stderr = (GuardedStream(s) if _is_terminal(s) else s for s in held)
    try:
        yield
    finally:
        sys.stdout, sys.stderr = held


__all__ = ["GuardedStream", "clean", "guarded_terminal"]
