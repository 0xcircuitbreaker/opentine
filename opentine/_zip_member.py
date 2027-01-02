"""Reading one member of an untrusted zip in bounded memory.

``zipfile`` inflates a bzip2 or LZMA member without a limit, whatever size the member
declares: a few hundred bytes can become gigabytes. Only stored and deflated members are
read, in small pieces, up to the declared size. Where the caller allows Zstandard, this
module inflates it itself: ``zipfile`` takes 64 KiB of it at once, which can hold 2 GiB.
"""

from __future__ import annotations

import struct
import zipfile
import zlib
from collections.abc import Iterator
from importlib import import_module

ZSTANDARD = 93  # ``zipfile.ZIP_ZSTANDARD`` from Python 3.14; older versions refuse it
_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_PIECE = 64 * 1024
_WINDOW_LOG = 26  # a Zstandard frame may ask for a history of at most 64 MiB


def check_method(info: zipfile.ZipInfo, *, zstandard: bool = False) -> None:
    """Raise ``BadZipFile`` for a member compressed in a way that cannot be bounded."""
    if info.compress_type not in _METHODS and not (zstandard and info.compress_type == ZSTANDARD):
        raise zipfile.BadZipFile(
            f"{info.filename!r} uses compression method {info.compress_type}; only stored and "
            "deflated members are read"
        )


def _packed(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> Iterator[bytes]:
    """The bytes *info* stores, still compressed, in small pieces.

    Read from the file itself: ``zipfile`` only hands out what it has inflated, and newer
    versions refuse an entry whose method was changed to get at them.
    """
    source = archive.fp
    if source is None:
        raise zipfile.BadZipFile("the zip is closed")
    source.seek(info.header_offset)
    header = source.read(30)
    if len(header) < 30 or header[:4] != b"PK\3\4":
        raise zipfile.BadZipFile(f"{info.filename!r} has no local header")
    flags, method = struct.unpack_from("<2H", header, 6)
    if (flags | info.flag_bits) & 1 or method != info.compress_type:
        raise zipfile.BadZipFile(f"{info.filename!r} is encrypted or its headers disagree")
    at = info.header_offset + 30 + sum(struct.unpack_from("<2H", header, 26))
    left = info.compress_size
    while left:
        source.seek(at)
        piece = source.read(min(_PIECE, left))
        if not piece:
            return
        yield piece
        at, left = at + len(piece), left - len(piece)


def _zstandard(archive: zipfile.ZipFile, info: zipfile.ZipInfo, room: int) -> bytes:
    """The one Zstandard frame of *info*, never more than a byte past *room*."""
    try:
        zstd = import_module("compression.zstd")
    except ImportError:
        raise NotImplementedError("Zstandard members need Python 3.14 or newer") from None
    limits = {zstd.DecompressionParameter.window_log_max: _WINDOW_LOG}
    decoder, out = zstd.ZstdDecompressor(options=limits), bytearray()
    pieces = _packed(archive, info)
    while not decoder.eof:
        piece = next(pieces, b"") if decoder.needs_input else b""
        if not piece and decoder.needs_input:
            raise zipfile.BadZipFile(f"{info.filename!r} ends before its Zstandard frame does")
        try:
            out += decoder.decompress(piece, max_length=room + 1 - len(out))
        except zstd.ZstdError as exc:
            raise zipfile.BadZipFile(f"{info.filename!r}: {exc}") from None
        if len(out) > room:
            raise zipfile.BadZipFile(f"{info.filename!r} is larger than it declares")
    if zlib.crc32(out) != info.CRC:
        raise zipfile.BadZipFile(f"Bad CRC-32 for file {info.filename!r}")
    return bytes(out)


def read_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int, *, zstandard: bool = False
) -> bytes:
    """The bytes of *info*: at most *limit*, and never more than it declares."""
    check_method(info, zstandard=zstandard)
    room = min(limit, info.file_size)
    if info.compress_type == ZSTANDARD:
        return _zstandard(archive, info, room)
    out = bytearray()
    with archive.open(info) as handle:
        while piece := handle.read(min(_PIECE, room - len(out)) or 1):
            out += piece
            if len(out) > room:
                raise zipfile.BadZipFile(f"{info.filename!r} is larger than it declares")
    return bytes(out)


__all__ = ["check_method", "read_member"]
