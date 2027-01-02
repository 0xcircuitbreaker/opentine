"""Pack once at the end of a command that records many runs.

Every finished recording may fold small packs together. A fleet import finishes hundreds,
and each fold read and compressed again what the folds before it had written.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from opentine.repository._autopack import HELD, maybe_autopack
from opentine.repository._types import Repo


@contextmanager
def packed_once(repo: Repo) -> Iterator[None]:
    """Do not auto-pack *repo* inside the block; then pack what it stored, if that is due."""
    state = repo.__dict__
    if HELD in state:
        yield
        return
    state[HELD] = True
    try:
        yield
    finally:
        del state[HELD]
        maybe_autopack(repo, own=frozenset(state.pop("_autopack_own", ())))


__all__ = ["packed_once"]
