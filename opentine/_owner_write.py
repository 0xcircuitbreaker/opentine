"""Owner-only (0600) direct file writes, shared by the CLI writers.

Not atomic: the file is opened in place. ``O_NOFOLLOW`` refuses a symlink at
the final component, and the mode is forced to 0600 before any byte is written,
so an existing file that is overwritten does not keep a wider mode.
"""

from __future__ import annotations

import os
from pathlib import Path

from opentine._safe_write import confine


def write_owner_only(path: str | Path, data: bytes, *, exclusive: bool) -> None:
    """Write *data* to *path* readable by the owner only.

    ``exclusive=True`` refuses an existing file (``FileExistsError``);
    ``exclusive=False`` truncates and overwrites one.
    """
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_EXCL if exclusive else os.O_TRUNC
    fd = os.open(confine(path), flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        if hasattr(os, "fchmod"):
            os.fchmod(handle.fileno(), 0o600)
        handle.write(data)


__all__ = ["write_owner_only"]
