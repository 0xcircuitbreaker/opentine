"""Reading an untrusted tar file in bounded memory (for :mod:`opentine._evolve_archive`).

``tarfile`` alone trusts what a tar says about itself: a long-name or PAX header is read
whole, at the size it declares, before any member is yielded, and a compressed tar is
inflated without a limit. So the container is inflated here first, in pieces, to a
temporary file that may hold :data:`MAX_TAR` bytes, and ``tarfile`` reads that through
:class:`_Capped`, which refuses to read more than :data:`MAX_HEADER` of one header, in one
read or (as Python 3.15 does) in several.
"""

from __future__ import annotations

import bz2
import contextlib
import gzip
import tarfile
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, Any

#: Room above the member bytes for headers, padding and end blocks.
OVERHEAD = 64 << 20
#: The largest long name or PAX header: a path, not a payload.
MAX_HEADER = 1 << 20
XZ_MEMORY = 256 << 20
_PIECE = 1 << 20
_SPOOL = 16 << 20


class TarTooLarge(ValueError):
    """A tar that needs more memory or space than an archive may."""


def lzma_error() -> type[Exception]:
    """``lzma.LZMAError``; a Python built without lzma cannot raise it."""
    try:
        from lzma import LZMAError
    except ImportError:
        return OSError
    return LZMAError


def _xz(path: Path) -> Iterator[bytes]:
    """Every xz stream of *path* (or one legacy lzma stream), with bounded decoder memory."""
    import lzma

    engine = None
    with open(path, "rb") as handle:
        while True:
            data = b""
            if engine is None or engine.eof:
                data = engine.unused_data.lstrip(b"\0") if engine else b""
                while not data:  # zero bytes may pad the space between two streams
                    if not (piece := handle.read(_PIECE)):
                        return
                    data = piece.lstrip(b"\0")
                engine = lzma.LZMADecompressor(memlimit=XZ_MEMORY)
            elif engine.needs_input and not (data := handle.read(_PIECE)):
                raise EOFError("the compressed tar ends early")
            yield engine.decompress(data, _PIECE)


def _pieces(path: Path) -> Iterator[bytes]:
    with open(path, "rb") as handle:
        head = handle.read(6)
    if head.startswith((b"\xfd7zXZ\0", b"\x5d\0\0")):
        yield from _xz(path)
        return
    opener: Callable[..., Any] = open
    if head.startswith(b"\x1f\x8b"):
        opener = gzip.open
    elif head.startswith(b"BZh"):
        opener = bz2.open
    with opener(path, "rb") as source:
        while piece := source.read(_PIECE):
            yield piece


class _Capped:
    """A seekable file whose headers are capped until :meth:`body` lifts the cap."""

    def __init__(self, handle: IO[bytes]) -> None:
        self._handle = handle
        self._limit = MAX_HEADER
        self._header = 0  # bytes read since the last header block
        self.seek, self.tell = handle.seek, handle.tell

    def read(self, size: int = -1) -> bytes:
        self._header = 0 if size == tarfile.BLOCKSIZE else self._header + size
        if size < 0 or self._header > self._limit:
            raise TarTooLarge(f"a tar header is over {MAX_HEADER} bytes")
        return self._handle.read(size)

    @contextlib.contextmanager
    def body(self, limit: int) -> Iterator[None]:
        held, self._limit, self._header = self._limit, max(limit, MAX_HEADER), 0
        try:
            yield
        finally:
            self._limit, self._header = held, 0


@contextlib.contextmanager
def open_tar(path: Path, max_bytes: int) -> Iterator[tuple[tarfile.TarFile, _Capped]]:
    """The tar file at *path* (plain, gzip, bzip2 or xz), inflated within *max_bytes* + headers."""
    limit, total = max_bytes + OVERHEAD, 0
    with tempfile.SpooledTemporaryFile(max_size=_SPOOL) as flat:
        for piece in _pieces(path):
            total += len(piece)
            if total > limit:
                raise TarTooLarge(f"over {limit} bytes once decompressed")
            flat.write(piece)
        flat.seek(0)
        capped = _Capped(flat)
        with tarfile.open(fileobj=capped, mode="r:") as archive:  # type: ignore[arg-type]
            yield archive, capped


__all__ = ["MAX_HEADER", "OVERHEAD", "TarTooLarge", "lzma_error", "open_tar"]
