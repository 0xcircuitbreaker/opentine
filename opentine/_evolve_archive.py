"""Reading an optimizer's checkpoint archive safely (0.98, experimental).

``tine lineage import|snapshot|resume-check`` read a framework's checkpoint as
untrusted input: a directory, a zip file or a tar file (optionally gzip). The
members come back as ``{relative posix path: bytes}``; nothing is extracted to
disk and no member's code is run. Refused, before any member is parsed:

* a member path that is absolute, has a drive, a backslash, an empty, ``.`` or
  ``..`` component (no traversal);
* a symlink, hard link, device or FIFO member, and in a directory any symlink;
* the same member path twice (an archive may not say two things at once);
* more than :data:`MAX_MEMBERS` members or :data:`MAX_BYTES` bytes in all; a zip
  member must be stored or deflated, a compressed tar is inflated only that far, and a
  header over 1 MiB is refused (:mod:`opentine._evolve_tar`).

:func:`load_json` reads a member's JSON through :mod:`opentine._json_shallow`,
refusing a repeated key and ``NaN``/``Infinity``; numbers keep their exact
decimal text.
"""

from __future__ import annotations

import os
import stat
import tarfile
import zipfile
import zlib
from decimal import Decimal
from functools import partial
from pathlib import Path
from typing import Any

from opentine import _json_shallow
from opentine._evolve_tar import TarTooLarge, lzma_error, open_tar
from opentine._zip_member import read_member

MAX_MEMBERS = 20_000
MAX_BYTES = 256 << 20


class ArchiveError(ValueError):
    """An archive that may not be read: unsafe, ambiguous or too large."""


def member_name(raw: str) -> str:
    """*raw* as a safe relative posix path, or :class:`ArchiveError`."""
    name = raw[:-1] if raw.endswith("/") else raw
    if not name or "\\" in name or "\x00" in name or name.startswith("/") or ":" in name:
        raise ArchiveError(f"unsafe member path {raw!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ArchiveError(f"unsafe member path {raw!r}")
    return name


class _Budget:
    def __init__(self) -> None:
        self.members: dict[str, bytes] = {}
        self.total = 0
        self.dirs = 0

    def entry(self, raw: str) -> None:
        """A directory entry: checked and counted against the member cap."""
        member_name(raw)
        self.dirs += 1
        if len(self.members) + self.dirs > MAX_MEMBERS:
            raise ArchiveError(f"over {MAX_MEMBERS} members")

    def add(self, raw: str, size: int, read: Any) -> None:
        name = member_name(raw)
        if name in self.members:
            raise ArchiveError(f"member {name!r} appears twice")
        if len(self.members) + self.dirs >= MAX_MEMBERS:
            raise ArchiveError(f"over {MAX_MEMBERS} members")
        if size < 0 or self.total + size > MAX_BYTES:
            raise ArchiveError(f"over {MAX_BYTES} bytes")
        data = read(MAX_BYTES - self.total + 1)
        if len(data) != size:
            raise ArchiveError(f"member {name!r} is not the size its header claims")
        self.total += len(data)
        self.members[name] = data


def _directory(root: Path, out: _Budget) -> None:
    for here, dirs, files in os.walk(root, followlinks=False):
        for entry in sorted(dirs + files):
            path = Path(here) / entry
            mode = path.lstat().st_mode
            rel = path.relative_to(root).as_posix()
            if stat.S_ISLNK(mode):
                raise ArchiveError(f"member {rel!r} is a symlink")
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise ArchiveError(f"member {rel!r} is not a regular file")
            with open(path, "rb") as handle:
                out.add(rel, path.lstat().st_size, handle.read)


def _zip(path: Path, out: _Budget) -> None:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            raw = info.orig_filename  # the stored name: Windows zipfile rewrites a backslash
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)):
                raise ArchiveError(f"member {info.filename!r} is not a regular file")
            if info.is_dir():
                out.entry(raw)
                continue
            out.add(raw, info.file_size, partial(read_member, archive, info))


def _tar(path: Path, out: _Budget) -> None:
    with open_tar(path, MAX_BYTES) as (archive, capped):
        for info in archive:
            if info.isdir():
                out.entry(info.name)
                continue
            if not info.isreg():
                raise ArchiveError(f"member {info.name!r} is not a regular file")
            handle = archive.extractfile(info)
            with capped.body(MAX_BYTES):
                out.add(info.name, info.size, handle.read)


def read(path: Path | str) -> dict[str, bytes]:
    """The archive at *path* as ``{member path: bytes}``; raises :class:`ArchiveError`."""
    path = Path(path)
    out = _Budget()
    try:
        if path.is_symlink():
            raise ArchiveError(f"{path} is a symlink")
        if path.is_dir():
            _directory(path, out)
        elif zipfile.is_zipfile(path):
            _zip(path, out)
        else:
            _tar(path, out)
    except tarfile.ReadError as exc:
        raise ArchiveError(f"{path} is not a directory, zip or tar archive: {exc}") from exc
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError, TarTooLarge, RecursionError,
            zlib.error, lzma_error()) as exc:  # fmt: skip
        raise ArchiveError(f"{path}: {exc}") from exc
    if not out.members:
        raise ArchiveError(f"{path} holds no files")
    return dict(sorted(out.members.items()))


def _no_constant(name: str) -> Any:
    raise ArchiveError(f"JSON constant {name} is refused (not a finite number)")


def load_json(raw: bytes, where: str) -> Any:
    """A member's JSON: duplicate keys and NaN/Infinity refused, decimals exact."""
    try:
        return _json_shallow.loads(raw, object_pairs_hook=_json_shallow.unique_pairs,
                                   parse_constant=_no_constant, parse_float=Decimal)  # fmt: skip
    except ArchiveError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise ArchiveError(f"{where}: {exc}") from exc


__all__ = ["MAX_BYTES", "MAX_MEMBERS", "ArchiveError", "load_json", "member_name", "read"]
