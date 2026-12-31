"""Writing below a repository's own folder without following a link out of it.

A ``.tine`` folder may come from someone else: a clone, an archive, a share. A link
planted in it must not decide where a state file, cache or lock is written, so every
write under ``.tine`` goes through this module (or :mod:`opentine.repository._paths`,
which it uses). ``tests/test_safe_write_static.py`` finds a write that does not.

:func:`confine` refuses a path whose part below the repository's folder holds a link, a
special file or a hard-linked file. A path outside any repository, such as an ``--out``
the user named, is returned as it is: following links there is the user's own choice.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import stat
from pathlib import Path
from typing import IO, Any

_STORE = ("objects", "refs", "config.json")


def _root(path: Path) -> Path | None:
    """The repository folder *path* lies in: the first ``.tine``, else a bare repository."""
    parts = path.parts
    if ".tine" in parts:
        return Path(*parts[: parts.index(".tine") + 1])
    for parent in path.parents:
        if parent.name and all(os.path.lexists(parent / name) for name in _STORE):
            return parent
    return None


def confine(path: str | Path) -> Path:
    """*path*, or :class:`~opentine.kernel.KernelError` if a link in a repository redirects it."""
    from opentine.kernel import KernelError
    from opentine.repository._paths import internal_path

    path = Path(path)
    root = _root(path)
    if root is None:
        return path
    if not os.path.lexists(root):
        return path  # nothing there yet, so nothing planted either
    if ".." in path.parts[len(root.parts) :]:
        raise KernelError("invalid internal repository path")
    return internal_path(root, *path.parts[len(root.parts) :])


def make_dir(path: str | Path, mode: int = 0o777) -> Path:
    """Create the folder *path* and its parents where they are missing."""
    path = confine(path)
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    return path


def write_bytes(path: str | Path, data: bytes) -> None:
    """Replace *path* atomically inside a repository; write it in place anywhere else.

    A repository's file goes through the steps of :mod:`opentine.repository._durable`: it is
    synced before it takes its name, and a failure leaves the old file and no other.
    """
    path = confine(path)
    if _root(path) is None:
        path.write_bytes(data)
        return
    from opentine.repository._durable import discard, fill, move_into_place

    staged = f"{path.parent / f'.{path.name}.{secrets.token_hex(8)}.tmp'}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fill(_nofollow(staged, flags), staged, data)
    try:
        if path.exists():
            os.chmod(staged, stat.S_IMODE(path.stat().st_mode))
    except BaseException:
        discard(staged)
        raise
    move_into_place(staged, path)


def write_text(
    path: str | Path, text: str, encoding: str = "utf-8", newline: str | None = None
) -> None:
    if newline is None and os.linesep != "\n":
        text = text.replace("\n", os.linesep)
    write_bytes(path, text.encode(encoding))


def open_file(path: str | Path, mode: str, **how: Any) -> IO[Any]:
    """``open(path, mode)`` for writing, never through a link inside a repository."""
    path = confine(path)
    if _root(path) is None:
        return open(path, mode, **how)
    return open(path, mode, opener=_nofollow, **how)


def _nofollow(name: str, flags: int) -> int:
    return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0), 0o666)


def connect(path: str | Path, **how: Any) -> sqlite3.Connection:
    """A writable SQLite connection to *path*; its side files may not be links either."""
    path = confine(path)
    for suffix in ("-journal", "-wal", "-shm"):
        confine(f"{path}{suffix}")
    return sqlite3.connect(path, **how)


__all__ = ["confine", "connect", "make_dir", "open_file", "write_bytes", "write_text"]
