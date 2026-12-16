"""Confined filesystem helpers for local v3 repositories."""

from __future__ import annotations

import errno
import os
import stat
import tempfile
import time
from collections.abc import Iterator
from contextvars import ContextVar
from pathlib import Path

from opentine._canon import _fsync_dir, full_fsync
from opentine.kernel import KernelError
from opentine.repository import _winretry


def linklike(path: Path) -> bool:
    """Recognize POSIX symlinks and Windows directory junctions."""
    junction = getattr(path, "is_junction", None)
    return path.is_symlink() or (callable(junction) and junction())


def _plain(path: Path) -> Path:
    """Drop the ``\\\\?\\`` prefix Windows realpath adds for a file it cannot open.

    Python 3.11's ``realpath`` falls back to the extended-length form when a
    file is mid-replace or delete-pending; the bare drive path is the same file.
    """
    text = str(path)
    if text.startswith("\\\\?\\") and not text.startswith("\\\\?\\UNC\\"):
        return Path(text[4:])
    return path


def _delete_pending(path: Path) -> bool:
    """Windows resolves a delete-pending file to ``C:\\$Extend\\$Deleted\\<id>``.

    That is the same file on its way out (NTFS POSIX-delete semantics), not an
    escape; the component walk has already ruled out links on the real path.
    """
    parts = [os.path.normcase(part) for part in path.parts[1:3]]
    return os.name == "nt" and parts == ["$extend", "$deleted"]


def _relative(path: Path, root: Path) -> tuple[str, ...]:
    """``path.relative_to(root).parts`` without 3.14's linear ``root in parents`` scan."""
    parts, base = path.parts, root.parts
    head = tuple(os.path.normcase(part) for part in parts[: len(base)])
    if len(parts) < len(base) or head != tuple(os.path.normcase(part) for part in base):
        raise ValueError(f"{path!s} is not relative to {root!s}")
    return parts[len(base) :]


def internal_path(root: Path, *parts: str) -> Path:
    """Return an internal path after rejecting traversal and symlink components."""
    root = Path(root)
    try:
        if linklike(root) or not root.is_dir():
            raise KernelError("repository root must be a real directory")
    except FileNotFoundError as exc:
        raise KernelError("repository root is missing") from exc
    candidate = root.joinpath(*parts)
    try:
        relative = Path(*_relative(candidate, root))
    except ValueError as exc:
        raise KernelError("repository path escapes its root") from exc
    if any(part in {"", ".", ".."} for part in relative.parts):
        raise KernelError("invalid internal repository path")
    current = root
    for index, part in enumerate(relative.parts):
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise KernelError(f"repository path cannot be inspected: {relative}") from exc
        if stat.S_ISLNK(info.st_mode) or linklike(current):
            raise KernelError(f"repository path contains a symlink: {relative}")
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise KernelError(f"repository path contains a special file: {relative}")
        # `> 1`, not `!= 1`. A concurrent ref commit renames a staged file over this
        # path, and during rename() the kernel briefly has both names pointing at one
        # inode, so a reader can observe nlink == 2 — and an unlinked-but-open target
        # reads as 0. Either tripped "!= 1" and made an ordinary concurrent update
        # look like a hard-link attack on a healthy repository.
        # A lock is published by hard-linking a private, already-stamped file into
        # place (``_lockfile.acquire``), so it has two names until the temp name is
        # removed, and keeps both if Windows refuses that removal. Nothing ever
        # writes through an existing lock, so two links there are not an attack.
        links = 2 if part.endswith(".lock") else 1
        if stat.S_ISREG(info.st_mode) and info.st_nlink > links:
            raise KernelError(f"repository path contains a hard-linked file: {relative}")
        if index < len(relative.parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise KernelError(f"repository path has a non-directory parent: {relative}")
    try:
        # Windows: resolving a file mid-replace by another process is a transient
        # sharing violation, not an escape; retry it before failing closed.
        resolved = _winretry.retry(lambda: candidate.resolve(strict=False))
        if _delete_pending(resolved):
            return candidate
        _relative(_plain(resolved), _plain(_winretry.retry(lambda: root.resolve(strict=True))))
    except OSError as exc:
        raise KernelError(f"repository path cannot be inspected: {relative}") from exc
    except (RuntimeError, ValueError) as exc:
        raise KernelError("repository path escapes its root") from exc
    return candidate


def internal_files(root: Path, branch: str) -> Iterator[Path]:
    """Walk an internal tree without following or accepting symlinks."""
    start = internal_path(root, branch)
    if not start.exists():
        return
    for directory, names, files in os.walk(start, followlinks=False):
        base = Path(directory)
        for name in names:
            path = internal_path(root, *(base / name).relative_to(root).parts)
            if not path.is_dir():
                if not os.path.lexists(path):
                    continue  # removed since the listing (a concurrent writer): not there
                raise KernelError("repository walk encountered a non-directory")
        for name in files:
            path = internal_path(root, *(base / name).relative_to(root).parts)
            if not path.is_file():
                if not os.path.lexists(path):
                    continue  # a temporary file renamed away since the listing (0.77)
                raise KernelError("repository walk encountered a non-file")
            yield path


#: While a loose write batch flushes, the directories :func:`atomic_bytes` and
#: :func:`durable_directory` change are collected here instead of synced per
#: file; the batch syncs each once, before its caller may move a ref.
DEFERRED_DIRS: ContextVar[set[Path] | None] = ContextVar("deferred_dirs", default=None)


def durable_directory(path: Path) -> None:
    """Create missing parents and fsync each directory that gains a child."""
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        current = current.parent
    for directory in reversed(missing):
        # Private inside a repository, like its objects; a project directory
        # created above one (``tine init new/dir``) keeps the umask's mode.
        directory.mkdir(mode=0o700 if ".tine" in directory.parts else 0o777, exist_ok=True)
        _sync_dir(directory.parent)


#: Structural directories a v3 repository keeps. git and tar drop them while
#: empty, so a repo committed to version control loses them; open() recreates
#: them so the store survives a checkout or archive round trip.
LAYOUT_DIRS = ("objects", "refs/annotations", "refs/heads", "refs/tags", "logs", "packs", "indexes")


def ensure_layout(tine: Path) -> None:
    """Create the standard repository directories if any are absent."""
    durable_directory(tine)
    for directory in LAYOUT_DIRS:
        durable_directory(internal_path(tine, *Path(directory).parts))


def _sync_dir(directory: Path) -> None:
    if (deferred := DEFERRED_DIRS.get()) is None:
        _fsync_dir(directory)
    else:
        deferred.add(directory)


def atomic_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes after the caller has confined ``path``."""
    for attempt in range(200):
        durable_directory(path.parent)
        try:
            fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
            break
        except OSError as exc:
            # gc removed the then-empty fan-out directory; macOS may report a
            # create inside a directory being unlinked as EINVAL, not ENOENT.
            vanished = exc.errno == errno.EINVAL and not path.parent.is_dir()
            # Windows: an rmdir'd directory stays delete-pending while any
            # handle (a scanner's listdir) is open, and a create inside it
            # fails with ERROR_ACCESS_DENIED (Errno 13), not ENOENT. Retry it
            # (bounded): the next pass recreates the directory once it is gone.
            pending = isinstance(exc, PermissionError) and _winretry.WINDOWS
            if not (isinstance(exc, FileNotFoundError) or vanished or pending) or attempt == 199:
                raise
            if attempt >= 3:  # a gc is sweeping hard: back off briefly
                time.sleep(0.001 * attempt)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            full_fsync(handle.fileno())
        _winretry.replace(temporary, path)  # Windows: a reader may hold the target
        _sync_dir(path.parent)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def install_verified(
    path: Path,
    data: bytes,
    label: str,
    *,
    equivalent=None,
    read_limit: int | None = None,
) -> bool:
    """Write verified bytes once, rejecting corrupt same-name local state."""
    try:
        # Windows: a concurrent writer of the same object may be replacing it.
        fd = _winretry.open_fd(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        atomic_bytes(path, data)
        return True
    except OSError as exc:
        raise KernelError(f"existing {label} cannot be safely read") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise KernelError(f"existing {label} is not a private regular file")
        limit = read_limit or len(data)
        if info.st_size > limit:  # the old over-read rejected it the same way
            raise KernelError(f"existing {label} does not match verified incoming bytes")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            # Size the read from fstat: asking for ``limit`` (256 MiB for an
            # object) per call made every already-stored write allocate it,
            # which on Windows cost seconds per recorded event. The +1 still
            # catches a file that grew after the fstat.
            existing = handle.read(min(limit, info.st_size) + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    matches = existing == data
    if not matches and equivalent:
        try:
            matches = equivalent(existing)
        except KernelError as exc:
            raise KernelError(f"existing {label} does not match verified incoming bytes") from exc
    if not matches:
        raise KernelError(f"existing {label} does not match verified incoming bytes")
    return False
