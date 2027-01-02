"""Read and authenticate a server's audit log without changing anything.

:class:`SQLiteBackend` is the wrong door for a check: opening it creates missing
tables, switches the journal mode and may heal the anchor. Even a read-only SQLite
connection can create files beside the database. So :func:`scan` copies the database
and its write-ahead log to a private temporary folder, and reads the copy: it walks
the whole HMAC chain and compares it with the anchor.

The server may be running. The copy is made under the lock the server appends with, so
the last row and the anchor belong together. Refs move outside that lock, so a copy
during which a file changed is thrown away and made again. The anchor must name the
last row, or the row before it: the server commits a row first and moves the anchor
second, and heals that one step itself.
"""

from __future__ import annotations

import errno
import os
import shutil
import sqlite3
import stat
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Protocol, TypeVar

from opentine.remote._audit import FIELDS, GENESIS, chain, read_anchor
from opentine.repository import _winshare

R = TypeVar("R", bound="Reader")
#: Copies to try before the log counts as always changing.
ATTEMPTS = 10
#: A named pipe or a device is opened without waiting, and then refused.
_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
_ROWS = "SELECT sequence," + ",".join(FIELDS) + ",prev_hash,row_hash FROM audit ORDER BY sequence"


class AuditLogError(RuntimeError):
    """The log could not be authenticated, so it proves nothing."""


class AuditLogBusy(RuntimeError):
    """The log kept changing, so no whole copy of it could be made."""


class Reader(Protocol):
    def gap(self) -> None:
        """Rows are missing before the next one."""

    def row(self, row: dict[str, str]) -> None: ...

    def finish(self, ref: Callable[[str, str], str | None]) -> None: ...


@contextmanager
def _append_lock(path: Path) -> Iterator[None]:
    """Hold the server's append lock, if it has one; never create it."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:  # no server ever wrote here, or a restored backup
        yield
        return
    try:
        _winshare.lock_exclusive(fd)
        try:
            yield
        finally:
            _winshare.unlock(fd)
    finally:
        os.close(fd)


def _stats(path: Path) -> list[tuple[int, int, int] | None]:
    found: list[tuple[int, int, int] | None] = []
    for name in (path, Path(f"{path}-wal")):
        try:
            info = name.stat()
        except FileNotFoundError:
            found.append(None)
        else:
            found.append((info.st_ino, info.st_mtime_ns, info.st_size))
    return found


def _copy_file(source: str, target: str) -> None:
    """Copy a regular file, no more of it than it held when opened."""
    flags = _FLAGS
    if source.endswith("-wal"):  # SQLite follows no link here either
        flags |= getattr(os, "O_NOFOLLOW", 0)
    with open(os.open(source, flags), "rb") as held, open(target, "wb") as out:
        info = os.fstat(held.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise AuditLogError(f"{source} is not a regular file")
        if info.st_size > shutil.disk_usage(os.path.dirname(target)).free:
            raise OSError(errno.ENOSPC, "no room in the temporary folder for a copy of", source)
        left = info.st_size
        while left and (chunk := held.read(min(left, 1 << 20))):
            out.write(chunk)
            left -= len(chunk)


def _copy(path: Path, copy: Path, key: bytes) -> str | None:
    """Copy the database to *copy*; the anchor of that moment, or None if it changed."""
    with _append_lock(Path(f"{path}.audit-lock")):
        before = _stats(path)
        for suffix in ("", "-wal"):
            try:
                _copy_file(f"{path}{suffix}", f"{copy}{suffix}")
            except FileNotFoundError:
                Path(f"{copy}{suffix}").unlink(missing_ok=True)
        try:
            anchor = read_anchor(Path(f"{path}.audit-head"), key)
        except (RuntimeError, ValueError) as exc:
            raise AuditLogError(f"{exc}; is TINE_KMS_KEY the server's key?") from exc
        if anchor is None:
            raise AuditLogError("the audit anchor is missing")
        return anchor if before[0] and before == _stats(path) else None


def _walk(copy: Path, anchor: str, key: bytes, reader: Reader) -> bool:
    """Feed every row to *reader*; whether the chain and its anchor held."""
    previous, last, expected = GENESIS, GENESIS, 1
    with closing(sqlite3.connect(copy)) as database:
        for sequence, *record in database.execute(_ROWS):
            row = dict(zip(FIELDS, record))
            if record[-2] != previous or chain(previous, row, key) != record[-1]:
                return False
            if sequence != expected:
                reader.gap()
            reader.row(row)
            last, previous, expected = previous, record[-1], sequence + 1

        def ref(tenant: str, name: str) -> str | None:
            row = database.execute(
                "SELECT oid FROM refs WHERE tenant=? AND name=?", (tenant, name)
            ).fetchone()
            return row[0] if row else None

        reader.finish(ref)
    return anchor in (previous, last)


def scan(root: str | Path, key: bytes, start: Callable[[], R]) -> R:
    """A reader from *start* that saw every row of the authenticated log under *root*.

    *start* is called once the log is copied, so what it reads is never older than the log.
    """
    path = Path(root).resolve() / "metadata.sqlite3"
    if not path.is_file():
        raise FileNotFoundError(f"no reference remote at {path.parent}")
    failed = False
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(min(0.5, 0.05 * 2**attempt))
        with tempfile.TemporaryDirectory(prefix="tine-audit-") as folder:
            copy = Path(folder, "log.sqlite3")
            anchor = _copy(path, copy, key)
            if anchor is None:
                continue
            reader, problem = start(), None
            try:
                if _walk(copy, anchor, key, reader):
                    return reader
            except (sqlite3.Error, KeyError, TypeError, ValueError) as exc:
                problem = exc
        if failed:  # twice: file times are too coarse to show every change
            why = f": {problem}" if problem else ""
            raise AuditLogError(f"the audit log failed authentication{why}") from problem
        failed = True
    raise AuditLogBusy("the audit log kept changing; try again, or stop the server")
