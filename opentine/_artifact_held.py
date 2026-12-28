"""One read of an artifact for a whole report.

``tine verify`` runs several checks, and each opens the file on its own. Inside
:func:`held_bytes` every one of them gets the bytes the first read returned, so a
file replaced half way cannot have one check describe one version and the next
check another.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

_HELD: ContextVar[dict[Path, bytes] | None] = ContextVar("held_artifacts", default=None)


def held(path: Path) -> bytes | None:
    """The bytes held for *path*, or ``None`` when nothing holds it."""
    found = _HELD.get()
    return found.get(path.absolute()) if found else None


@contextmanager
def held_bytes(path: str | Path) -> Iterator[None]:
    """Answer every read of *path* inside the block with the bytes it has now."""
    from opentine._artifact_io import read_artifact_bytes

    try:
        now = {Path(path).absolute(): read_artifact_bytes(path)}
    except (OSError, ValueError):  # unreadable: each check says so itself
        now = {}
    token = _HELD.set({**(_HELD.get() or {}), **now})
    try:
        yield
    finally:
        _HELD.reset(token)


__all__ = ["held", "held_bytes"]
