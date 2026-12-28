"""Secret files the owner keeps for later: create-exclusive, 0600, never a link.

Used for the contradiction-probe seed (``tine dataset probe-add --secret``): it
opens the sealed probe positions, so a candidate or loop that could read it could
tell probes apart. :func:`write_new` creates the file with ``O_CREAT|O_EXCL|
O_NOFOLLOW`` at mode 0600 (a planted link or an existing file is refused, never
followed or overwritten) and fsyncs it. :func:`read_owner_only` refuses a link
and, on POSIX, a file group or others can read -- ssh's rule, enforced rather than
warned about. Windows has no POSIX modes; there the create is still exclusive and
the file inherits its folder's ACL (best effort, as for key files).
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from opentine._safe_write import confine

#: A seed is small; refuse to slurp anything bigger.
MAX_BYTES = 1 << 20


class PrivateFileError(ValueError):
    """A secret file that is unsafe to write or to trust."""


def refuse_existing(path: str | Path) -> None:
    """Fail before any work when *path* (a file or a link) is already there."""
    path = Path(path)
    if os.path.lexists(path):
        kind = "a link" if path.is_symlink() else "a file"
        raise PrivateFileError(f"{path} already exists ({kind}); refusing to overwrite it")


def write_new(path: str | Path, data: bytes) -> None:
    """Create *path* holding *data*, owner-only; refuse an existing file or link."""
    path = confine(path)
    refuse_existing(path)
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))  # fmt: skip
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise PrivateFileError(f"{path} already exists; refusing to overwrite it") from exc
    try:
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)  # the umask cannot widen it, but be explicit
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def read_owner_only(path: str | Path) -> bytes:
    """The bytes of *path*, refusing a link or (POSIX) a group/world-readable file."""
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    linked = f"{path} is a link; a secret file must be a regular file"
    if path.is_symlink():
        raise PrivateFileError(linked)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if path.is_symlink():  # swapped in after the check
            raise PrivateFileError(linked) from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise PrivateFileError(f"{path} is not a regular file")
        mode = stat.S_IMODE(info.st_mode)
        if os.name == "posix" and mode & 0o077:
            raise PrivateFileError(
                f"{path} is readable by group or others (mode {mode:04o}); a probe "
                f"seed others can read is not sealed: run `chmod 600 {path}`")  # fmt: skip
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > MAX_BYTES:
                raise PrivateFileError(f"{path} exceeds the 1 MiB limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


__all__ = ["MAX_BYTES", "PrivateFileError", "read_owner_only", "refuse_existing", "write_new"]
