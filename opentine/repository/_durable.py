"""The steps every durable write in a repository is made of.

A writer composes these and keeps its own order, because the order is its crash
story: a pack renames its body before its index, a ref transaction writes its
journal before any ref. What is shared is only what they all did alike: bytes
that are synced before the file takes its real name, a temporary file that does
not outlive a failure, and putting a file back without replacing a newer one.
Each step that names a file also refuses a folder that a link in a repository leads
elsewhere (:func:`opentine._safe_write.confine`), whatever its caller has checked.

*sync* is ``os.fsync`` for refs, reflogs and journals, and ``full_fsync`` (which
reaches the platter on macOS) for objects and packs.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from pathlib import Path

from opentine._canon import full_fsync
from opentine._safe_write import confine
from opentine.repository import _winretry


def write_synced(fd: int, data: bytes, *, full: bool = False) -> None:
    """Write *data* to *fd*, sync it and close it; *fd* is closed on failure too."""
    sync: Callable[[int], None] = full_fsync if full else os.fsync
    try:
        handle = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)  # an open file cannot be unlinked on Windows
        raise
    with handle:
        handle.write(data)
        handle.flush()
        sync(handle.fileno())


def open_new(path: Path) -> int:
    """A descriptor for a new owner-only file; ``FileExistsError`` if *path* is there."""
    confine(path.parent)
    return os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)


def fill(fd: int, temporary: str, data: bytes, *, full: bool = False) -> None:
    """:func:`write_synced` for a temporary file, which a failure removes."""
    try:
        write_synced(fd, data, full=full)
    except BaseException:
        discard(temporary)  # already gone must not hide the failure
        raise


def staged(directory: Path, name: str, data: bytes, *, full: bool = False) -> str:
    """The path of a synced temporary file beside where *name* will go."""
    fd, temporary = tempfile.mkstemp(dir=confine(directory), prefix=f".{name}.")
    fill(fd, temporary, data, full=full)
    return temporary


def discard(temporary: str) -> None:
    """Remove a staging file, unless it was already renamed into place."""
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass


def move_into_place(temporary: str, path: Path) -> None:
    """Replace *path* with a staged file, or remove the staged file and raise.

    The caller syncs the directory: some defer it, one per batch.
    """
    try:
        confine(path.parent)
        _winretry.replace(temporary, path)  # Windows: a reader may hold the target
    finally:
        discard(temporary)


def put_back(aside: Path, path: Path) -> None:
    """Return a file that was renamed *aside*; a copy written at *path* since wins.

    Only for content-addressed files, where both copies hold the same bytes. A
    lock is not one: ``_lockfile`` keeps what it cannot put back, and says so.
    """
    confine(path.parent)
    try:
        os.link(aside, path)
    except FileExistsError:
        pass
    os.unlink(aside)
